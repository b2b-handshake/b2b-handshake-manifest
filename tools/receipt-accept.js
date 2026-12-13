#!/usr/bin/env node
// B2B-HM v0.2 (T-216) — Paso 2: verifica la HandshakeRequest entrante contra el
// DNS del iniciador y la co-firma con la llave LOCAL de la contraparte.
// Guardarraíl: ejecutar solo tras confirmación humana explícita (la firma es
// un acto público de reputación; nunca co-firmar por inercia de un agente).
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { resolveTxt } from 'node:dns/promises';
import { acceptHandshakeRequest } from './lib/core.js';

function usage() {
  console.error(`Uso: node tools/receipt-accept.js <solicitud.json> [opciones]

  --key <pem>                 llave privada de la contraparte (default: $B2B_HM_PRIVATE_KEY_PATH o ~/.config/b2b-hm/keys/<counterparty>.private.pem)
  --initiator-pubkey <b64url> llave pública SPKI del iniciador (alternativa a DNS, para pruebas)
  --out <archivo>             escribe el handshake.json co-firmado (default: stdout)
  --confirm-human             confirmación humana explícita de la aceptación (obligatoria)

Exit codes: 0 ok · 1 firma/solicitud inválida · 2 error de uso/lectura`);
}

const args = process.argv.slice(2);
let input = null;
const opts = { confirmHuman: false };
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--help' || a === '-h') { usage(); process.exit(0); }
  else if (a === '--confirm-human') opts.confirmHuman = true;
  else if (a === '--key' || a === '--initiator-pubkey' || a === '--out') {
    if (i === args.length - 1) { console.error(`${a} requiere un valor`); process.exit(2); }
    opts[a.slice(2).replace('-', '')] = args[++i];
  } else if (a.startsWith('--')) { console.error(`flag desconocido: ${a}`); usage(); process.exit(2); }
  else if (!input) input = a;
  else { console.error(`argumento inesperado: ${a}`); usage(); process.exit(2); }
}
if (!input) { usage(); process.exit(2); }
if (!opts.confirmHuman) {
  console.error('[CONFIRMATION_REQUIRED] co-firmar es un acto público de reputación: re-ejecuta con --confirm-human tras revisar la solicitud con un humano.');
  process.exit(2);
}

let request;
try { request = JSON.parse(readFileSync(input, 'utf8')); }
catch (e) { console.error(`no se pudo leer/parsear ${input} (${e.message})`); process.exit(2); }

const cpDomain = request?.counterparty?.domain;
const keyPath = opts.key ?? process.env.B2B_HM_PRIVATE_KEY_PATH
  ?? (cpDomain ? join(homedir(), '.config', 'b2b-hm', 'keys', `${cpDomain}.private.pem`) : null);
if (!keyPath || !existsSync(keyPath)) { console.error(`llave privada de la contraparte no encontrada${keyPath ? `: ${keyPath}` : ''} (usa --key <pem> o B2B_HM_PRIVATE_KEY_PATH)`); process.exit(2); }

const dnsResolver = async (host) => (await resolveTxt(host)).map((chunks) => chunks.join(''));
let receipt;
try {
  receipt = await acceptHandshakeRequest(request, readFileSync(keyPath, 'utf8'), {
    dnsResolver,
    ...(opts.initiatorpubkey ? { initiatorPublicKeyB64Url: opts.initiatorpubkey } : {}),
  });
} catch (e) {
  console.error(`[ACCEPT_FAILED] ${e.message}`);
  process.exit(1);
}
const json = `${JSON.stringify(receipt, null, 2)}\n`;
if (opts.out) writeFileSync(opts.out, json);
else process.stdout.write(json);
console.error(`receipt_id: ${receipt.receipt_id} (co-firmado; entrégalo al iniciador${receipt.public_disclosure ? ' y publícalo en /.well-known/b2b-handshakes.json si ambas partes lo acordaron' : ' — recibo privado, no lo publiques'})`);
