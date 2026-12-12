#!/usr/bin/env node
// B2B-HM/0.1 — valida un manifiesto contra las reglas duras (SPEC §5) y,
// opcionalmente, contra el TXT DNS _b2b-hm.<dominio> y el historial local.
// Modo estricto (default): exige status "published". Con --draft valida un
// borrador de trabajo (SPEC §2.1): sin firma/hash/TTL, con warnings de pre-vuelo.
import { readFileSync } from 'node:fs';
import { resolveTxt } from 'node:dns/promises';
import { validateManifest } from './lib/core.js';

function usage() {
  console.error(`Uso: node tools/validate.js <manifiesto.json> [opciones]

  --draft      valida un borrador (status "draft"): estructura, tope de 5 capacidades,
               SLA <=72h y URLs HTTPS; omite firma/hash/expiración y emite warnings
               de pre-vuelo (placeholders, standards vacío, proofs a la raíz).
               En este modo --dns/--previous/--history no aplican (relojes inactivos).
  --previous   manifiesto firmado anterior (cadena previous_hash + lock 30d)
  --history    archivo JSON de historial con removed_capabilities (cooldown 180d)
  --dns        consulta los TXT _b2b-hm.<dominio> y los compara con trust.public_key
               (en rotación pueden coexistir K1 y K2: basta que uno coincida, SPEC §8).
               Sin --dns la salida dice explícitamente "identidad NO autenticada":
               una firma local válida no prueba control del dominio.
  --origin-host <host>
               exige que el hostname de origen (o el host de una URL https://)
               coincida exactamente con identity.domain del manifiesto
  --at         fecha ISO de validación (default: ahora) — útil para tests y re-firmas
  --json       salida JSON para agentes

Exit codes: 0 válido · 1 inválido (reglas duras) · 2 error de uso/lectura`);
}

const args = process.argv.slice(2);
let input = null;
const opts = { previous: null, history: null, dns: false, at: undefined, json: false, draft: false, originHost: undefined };
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  const next = () => {
    if (!args[i + 1]) { console.error(`${a} requiere un valor`); process.exit(2); }
    return args[++i];
  };
  if (a === '--help' || a === '-h') { usage(); process.exit(0); }
  else if (a === '--previous') opts.previous = next();
  else if (a === '--history') opts.history = next();
  else if (a === '--at') opts.at = next();
  else if (a === '--origin-host') opts.originHost = next();
  else if (a.startsWith('--origin-host=')) opts.originHost = a.slice('--origin-host='.length);
  else if (a === '--draft') opts.draft = true;
  else if (a === '--dns') opts.dns = true;
  else if (a === '--json') opts.json = true;
  else if (a.startsWith('--')) { console.error(`flag desconocido: ${a}`); usage(); process.exit(2); }
  else if (!input) input = a;
  else { console.error(`argumento inesperado: ${a}`); usage(); process.exit(2); }
}
if (!input) { usage(); process.exit(2); }

// H-04 (v0.1.3): --at no parseable es error de uso (exit 2), jamás validación
// silenciosamente sin relojes (fail-open de EXPIRED / PUBLISHED_IN_FUTURE).
if (opts.at !== undefined && Number.isNaN(Date.parse(opts.at))) {
  console.error(`[AT_INVALID] --at no es una fecha válida: ${JSON.stringify(opts.at)} (se esperaba una fecha ISO-8601)`);
  process.exit(2);
}

function readJson(path, label) {
  try {
    return JSON.parse(readFileSync(path, 'utf8'));
  } catch (e) {
    console.error(`${label}: no se pudo leer/parsear ${path} (${e.message})`);
    process.exit(2);
  }
}

const manifest = readJson(input, 'manifiesto');
const previous = opts.previous ? readJson(opts.previous, 'manifiesto previo') : null;

let history = [];
if (opts.history) {
  const raw = readJson(opts.history, 'historial');
  if (Array.isArray(raw)) history = raw;
  else if (Array.isArray(raw.snapshots)) history = raw.snapshots;
  else if (Array.isArray(raw.history)) history = raw.history;
  else { console.error('--history: formato no reconocido (se espera arreglo, {snapshots:[...]} o {history:[...]})'); process.exit(2); }
}

function originHostFrom(value) {
  const v = String(value).trim();
  if (v.includes('://')) {
    try { return new URL(v).hostname; } catch { return v; }
  }
  return v.split('/')[0].split(':')[0];
}

let dnsTxts;
let dnsError = null;
let dnsVerified = false;
if (opts.dns && !opts.draft) {
  const host = manifest?.trust?.dns_verification_host ?? `_b2b-hm.${manifest?.identity?.domain ?? ''}`;
  try {
    const records = await resolveTxt(host);
    dnsTxts = records.map((chunks) => chunks.join(''));
    if (dnsTxts.length === 0) dnsError = `no se encontraron registros TXT en ${host}`;
  } catch (e) {
    dnsError = `no se pudo resolver el TXT ${host} (${e.code ?? e.message})`;
  }
}

const result = validateManifest(manifest, {
  ...(opts.draft ? { draft: true } : {}),
  ...(opts.at !== undefined ? { at: opts.at } : {}),
  ...(previous ? { previous } : {}),
  history,
  ...(dnsTxts ? { dnsTxts } : {}),
  ...(opts.originHost !== undefined ? { originHost: originHostFrom(opts.originHost) } : {}),
});
if (dnsError) result.errors.push({ code: 'DNS_LOOKUP_FAILED', message: dnsError });
result.valid = result.errors.length === 0;
dnsVerified = opts.dns && !opts.draft && !dnsError && result.valid;
// Sin --dns, firma+hash solo prueban consistencia interna: la identidad NO está
// autenticada. Se dice explícitamente (SPEC §9) en vez de un "✓ válido" ambiguo.
if (!opts.dns && !opts.draft) {
  result.warnings.push({
    code: 'DNS_NOT_VERIFIED',
    message: 'sin --dns no se contrastó el TXT _b2b-hm.<dominio>: la firma es localmente válida pero la identidad NO está autenticada (cualquiera puede autofirmar un manifiesto)',
  });
}

if (opts.json) {
  console.log(JSON.stringify({
    valid: result.valid,
    file: input,
    mode: opts.draft ? 'draft' : 'published',
    status: manifest?.status ?? null,
    manifest_hash: manifest?.trust?.manifest_hash ?? null,
    dns_verified: dnsVerified,
    origin_host: opts.originHost !== undefined ? originHostFrom(opts.originHost) : null,
    errors: result.errors,
    warnings: result.warnings,
  }, null, 2));
} else if (result.valid && opts.draft) {
  console.log(`✓ válido como borrador (draft, no publicable): ${input}`);
  for (const w of result.warnings) console.log(`  ⚠ [${w.code}] ${w.message}`);
} else if (result.valid && opts.dns) {
  console.log(`✓ válido (B2B-HM/0.1) [DNS verificado]: ${manifest.trust.manifest_hash}`);
  for (const w of result.warnings) console.log(`  ⚠ [${w.code}] ${w.message}`);
} else if (result.valid) {
  console.log(`✓ firma local válida (SIN verificación DNS — identidad NO autenticada): ${manifest.trust.manifest_hash}`);
  for (const w of result.warnings) console.log(`  ⚠ [${w.code}] ${w.message}`);
} else {
  console.log(`✗ inválido: ${input}`);
  for (const e of result.errors) console.log(`  - [${e.code}] ${e.message}`);
  for (const w of result.warnings) console.log(`  ⚠ [${w.code}] ${w.message}`);
}
process.exit(result.valid ? 0 : 1);
