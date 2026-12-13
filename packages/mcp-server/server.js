#!/usr/bin/env node
// @b2b-handshake-manifest/mcp — servidor MCP (stdio, JSON-RPC 2.0) para B2B-HM v0.2.
// Cero dependencias: usa el core vendorizado en ./lib/core.js (sincronizado por scripts/sync-core.mjs en prepack).
// SEGURIDAD: la llave privada se lee SOLO desde $B2B_HM_PRIVATE_KEY_PATH en el
// proceso del servidor; jamás se devuelve en respuestas ni entra al contexto
// del LLM. accept_handshake_request exige userConfirmed=true (confirmación
// humana explícita en la UI del host) antes de co-firmar.
import { readFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import {
  auditHandshakes,
  acceptHandshakeRequest,
  createHandshakeRequest,
  discoverManifest,
  validateManifest,
} from './lib/core.js';

export const TOOLS = [
  {
    name: 'verify_b2b_domain',
    description: 'Descubre y verifica un dominio B2B-HM (Niveles 0, 1 y 2): manifiesto, firma Ed25519 + DNS TXT si aplica, y auditoría anti-Sybil de /.well-known/b2b-handshakes.json si existe.',
    inputSchema: {
      type: 'object',
      required: ['domain'],
      properties: { domain: { type: 'string', description: 'Dominio a verificar (ej. baitolab.cl)' } },
      additionalProperties: false,
    },
  },
  {
    name: 'check_prospect_fit',
    description: 'Evalúa si una oferta calza con las needs declaradas del dominio, respetando allowed_intents y rejection_cooldown_days.',
    inputSchema: {
      type: 'object',
      required: ['domain', 'offer'],
      properties: {
        domain: { type: 'string' },
        offer: {
          type: 'object',
          required: ['title'],
          properties: {
            title: { type: 'string' },
            description: { type: 'string' },
            intent: { type: 'string', enum: ['active_need_response', 'contextual_pitch', 'partnership_inquiry', 'newsletters_and_marketing'] },
          },
          additionalProperties: false,
        },
        lastRejectionAt: { type: 'string', description: 'ISO-8601 del último rechazo conocido (para respetar el cooldown)' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'create_handshake_request',
    description: 'Crea y firma una HandshakeRequest (Paso 1) con la llave local del servidor ($B2B_HM_PRIVATE_KEY_PATH). Devuelve el paquete listo para enviar (JSON + prompt + enlace #accept). La llave nunca se expone al LLM.',
    inputSchema: {
      type: 'object',
      required: ['counterpartyDomain', 'category', 'summary'],
      properties: {
        counterpartyDomain: { type: 'string' },
        category: { type: 'string', enum: ['proposal-answered', 'technical-diagnosis', 'service-delivery', 'partnership'] },
        summary: { type: 'string', maxLength: 240 },
        publicDisclosure: { type: 'boolean', default: true },
        prevReceiptHash: { type: 'string' },
        counterpartyKeyFingerprint: { type: 'string' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'accept_handshake_request',
    description: 'Verifica una HandshakeRequest entrante contra el DNS del iniciador y la co-firma (Paso 2) SOLO con confirmación humana explícita (userConfirmed=true, que el host debe pedir al usuario). Sin confirmación devuelve una vista previa y NO firma.',
    inputSchema: {
      type: 'object',
      required: ['request'],
      properties: {
        request: { type: 'object', description: 'HandshakeRequest recibida (objeto JSON)' },
        userConfirmed: { type: 'boolean', description: 'true solo tras confirmación humana explícita en la UI' },
      },
      additionalProperties: false,
    },
  },
];

function toolText(data, isError = false) {
  return { content: [{ type: 'text', text: JSON.stringify(data) }], ...(isError ? { isError: true } : {}) };
}

function localPrivateKeyPem(ctx) {
  const env = ctx.env ?? process.env;
  const path = env.B2B_HM_PRIVATE_KEY_PATH;
  if (!path) throw new Error('configuración faltante: define B2B_HM_PRIVATE_KEY_PATH en el entorno del servidor MCP (la llave nunca viaja por el contexto del LLM)');
  return readFileSync(path, 'utf8');
}

const STOPWORDS = new Set(['para', 'con', 'sin', 'una', 'uno', 'los', 'las', 'del', 'por', 'que', 'esta', 'este', 'esto', 'como', 'mas', 'más', 'the', 'and', 'for', 'with', 'your', 'you']);
function tokens(text) {
  return new Set(String(text ?? '').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '')
    .split(/[^a-z0-9]+/).filter((t) => t.length >= 4 && !STOPWORDS.has(t)));
}

async function callTool(name, args = {}, ctx = {}) {
  try {
    if (name === 'verify_b2b_domain') {
      const domain = args.domain;
      const discovered = await discoverManifest(domain, { dnsResolver: ctx.dnsResolver, fetchImpl: ctx.fetchImpl });
      const { manifest } = discovered;
      let validation = null;
      if (discovered.level >= 1) {
        validation = validateManifest(manifest, { dnsTxts: discovered.dnsTxts, originHost: discovered.domain });
      }
      let handshakesAudit = null;
      const hsUrl = manifest?.reputation?.handshakes_url ?? `https://${discovered.domain}/.well-known/b2b-handshakes.json`;
      try {
        const fetchImpl = ctx.fetchImpl ?? globalThis.fetch;
        const resp = await fetchImpl(hsUrl, { headers: { accept: 'application/json' } });
        if (resp && resp.ok !== false) {
          const list = JSON.parse(await resp.text());
          if (Array.isArray(list)) handshakesAudit = await auditHandshakes(list, { dnsResolver: ctx.dnsResolver });
        }
      } catch { handshakesAudit = null; }
      return toolText({
        domain: discovered.domain,
        level: discovered.level,
        method: discovered.method,
        manifestUrl: discovered.manifestUrl,
        valid: validation ? validation.valid : null,
        errors: validation?.errors ?? [],
        warnings: validation?.warnings ?? [],
        identity: manifest?.identity ?? null,
        capabilities: (manifest?.capabilities ?? []).map((c) => ({ id: c.id, title: c.title })),
        needs: manifest?.needs ?? [],
        reputation: manifest?.reputation ?? null,
        handshakes_audit: handshakesAudit,
      });
    }
    if (name === 'check_prospect_fit') {
      const domain = args.domain;
      const offer = args.offer ?? {};
      const discovered = await discoverManifest(domain, { dnsResolver: ctx.dnsResolver, fetchImpl: ctx.fetchImpl });
      const { manifest } = discovered;
      const offerTokens = tokens(`${offer.title ?? ''} ${offer.description ?? ''}`);
      const matched = (manifest?.needs ?? [])
        .filter((n) => n.status === 'open' || n.status === 'exploratory')
        .map((n) => {
          const needTokens = tokens(`${n.title ?? ''} ${n.criteria ?? ''} ${n.id ?? ''}`);
          const score = [...offerTokens].filter((t) => needTokens.has(t)).length;
          return { id: n.id, title: n.title, score };
        })
        .filter((m) => m.score > 0)
        .sort((a, b) => b.score - a.score);
      const intents = manifest?.contact_policy?.allowed_intents ?? {};
      const intentAllowed = offer.intent ? intents[offer.intent] !== false : true;
      const cooldownDays = manifest?.contact_policy?.cadence_limits?.rejection_cooldown_days ?? 30;
      let cooldownActive = false;
      if (args.lastRejectionAt) {
        const days = (Date.now() - Date.parse(args.lastRejectionAt)) / 86400000;
        cooldownActive = Number.isFinite(days) && days < cooldownDays;
      }
      const fit = matched.length > 0 && intentAllowed && !cooldownActive;
      return toolText({
        domain: discovered.domain,
        level: discovered.level,
        fit,
        matchedNeeds: matched,
        intentAllowed,
        cooldown: { active: cooldownActive, rejection_cooldown_days: cooldownDays },
        reason: !intentAllowed
          ? 'la política de contacto del dominio no permite este intent'
          : cooldownActive
            ? `dentro del período de enfriamiento post-rechazo (${cooldownDays}d): no insistir`
            : matched.length === 0
              ? 'sin coincidencias con needs open/exploratory declaradas'
              : 'coincidencia con needs declaradas y política de contacto compatible',
      });
    }
    if (name === 'create_handshake_request') {
      const env = ctx.env ?? process.env;
      const initiatorDomain = env.B2B_HM_DOMAIN;
      if (!initiatorDomain) throw new Error('configuración faltante: define B2B_HM_DOMAIN en el entorno del servidor MCP');
      const pem = localPrivateKeyPem(ctx);
      const { request, acceptUrl, acceptPayload } = createHandshakeRequest({
        initiatorDomain,
        counterpartyDomain: args.counterpartyDomain,
        counterpartyKeyFingerprint: args.counterpartyKeyFingerprint ?? null,
        category: args.category,
        summary: args.summary,
        publicDisclosure: args.publicDisclosure ?? true,
        prevReceiptHash: args.prevReceiptHash ?? null,
      }, pem);
      const prompt = [
        'Recibiste una solicitud de handshake B2B-HM. Antes de aceptarla, verifica la firma del iniciador con la tool verify_b2b_domain o el validador web, y pide confirmación humana explícita.',
        `Para aceptarla, co-fírmala con tu herramienta MCP accept_handshake_request (solo tras confirmación del usuario) o en https://b2b-handshake.github.io/#accept=${acceptPayload}`,
        'Solicitud (JSON):', '```json', JSON.stringify(request, null, 2), '```',
      ].join('\n');
      return toolText({ request, acceptUrl, acceptPayload, prompt });
    }
    if (name === 'accept_handshake_request') {
      const request = args.request;
      if (args.userConfirmed !== true) {
        return toolText({
          status: 'awaiting_confirmation',
          message: 'Guardarraíl anti prompt-injection: no se co-firma sin confirmación humana explícita. Muestra esta vista previa al usuario y vuelve a llamar con userConfirmed=true solo si aprueba.',
          preview: request ? {
            initiator: request.initiator, counterparty: request.counterparty,
            category: request.category, summary: request.summary,
            public_disclosure: request.public_disclosure, issued_at: request.issued_at,
          } : null,
        });
      }
      const pem = localPrivateKeyPem(ctx);
      const receipt = await acceptHandshakeRequest(request, pem, { dnsResolver: ctx.dnsResolver });
      return toolText({ status: 'accepted', receipt });
    }
    return toolText({ error: `herramienta desconocida: ${name}` }, true);
  } catch (e) {
    return toolText({ error: String(e?.message ?? e) }, true);
  }
}

export async function handleRequest(msg, ctx = {}) {
  if (!msg || typeof msg.method !== 'string') return null;
  if (msg.method.startsWith('notifications/')) return null;
  const id = msg.id ?? null;
  try {
    if (msg.method === 'initialize') {
      const requested = msg.params?.protocolVersion;
      return { jsonrpc: '2.0', id, result: { protocolVersion: requested ?? '2024-11-05', capabilities: { tools: {} }, serverInfo: { name: '@b2b-handshake-manifest/mcp', version: '0.2.0' } } };
    }
    if (msg.method === 'ping') return { jsonrpc: '2.0', id, result: {} };
    if (msg.method === 'tools/list') return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
    if (msg.method === 'tools/call') {
      const result = await callTool(msg.params?.name, msg.params?.arguments ?? {}, ctx);
      return { jsonrpc: '2.0', id, result };
    }
    return { jsonrpc: '2.0', id, error: { code: -32601, message: `método no soportado: ${msg.method}` } };
  } catch (e) {
    return { jsonrpc: '2.0', id, error: { code: -32603, message: String(e?.message ?? e) } };
  }
}

export { callTool };

/** Bucle stdio (una línea JSON-RPC por mensaje). Lo invoca bin/cli.js. */
export function startStdioServer(ctx = {}) {
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let msg;
    try { msg = JSON.parse(trimmed); } catch { return; }
    const response = await handleRequest(msg, ctx);
    if (response) process.stdout.write(`${JSON.stringify(response)}\n`);
  });
  return rl;
}

const isMain = process.argv[1] && import.meta.url === `file://${process.argv[1]}`;
if (isMain) startStdioServer();
