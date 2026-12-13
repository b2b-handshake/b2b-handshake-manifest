#!/usr/bin/env node
// B2B-HM v0.2 (T-216) — Paso 1: crea una HandshakeRequest firmada por el iniciador.
// La llave privada se lee de --key <pem> o de $B2B_HM_PRIVATE_KEY_PATH; nunca se imprime.
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { createHandshakeRequest } from './lib/core.js';

function usage() {
  console.error(`Uso: node tools/receipt-create.js --initiator <dominio> --counterparty <dominio> [opciones]

  --initiator <dominio>        dominio iniciador (identity del emisor)
  --counterparty <dominio>     dominio contraparte que debe aceptar
  --category <cat>             proposal-answered | technical-diagnosis | service-delivery | partnership
  --summary "<texto>"          resumen público acordado (máx. 240 caracteres, sin datos confidenciales)
  --key <pem>                  llave privada del iniciador (default: $B2B_HM_PRIVATE_KEY_PATH o ~/.config/b2b-hm/keys/<initiator>.private.pem)
  --counterparty-fingerprint <sha256:...>   huella conocida de la contraparte (opcional)
  --prev-receipt-hash <sha256:...>          hash del último recibo propio en la cadena (opcional)
  --no-public-disclosure       recibo privado (public_disclosure=false, respaldo interno)
  --out <archivo>              escribe el JSON de la solicitud (default: stdout)
  --accept-url-out <archivo>   escribe solo la URL #accept=<base64url>

Exit codes: 0 ok · 1 solicitud inválida · 2 error de uso/lectura`);
}

const args = process.argv.slice(2);
const opts = { category: 'partnership', publicDisclosure: true };
const need = (flag) => {
  const i = args.indexOf(flag);
  if (i < 0 || i === args.length - 1) { console.error(`${flag} requiere un valor`); usage(); process.exit(2); }
  return args[i + 1];
};
const has = (flag) => args.includes(flag);
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--help' || a === '-h') { usage(); process.exit(0); }
  else if (a === '--initiator' || a === '--counterparty' || a === '--category' || a === '--summary' || a === '--key'
    || a === '--counterparty-fingerprint' || a === '--prev-receipt-hash' || a === '--out' || a === '--accept-url-out') i++; // valor consumido arriba
  else if (a === '--no-public-disclosure') opts.publicDisclosure = false;
  else if (a.startsWith('--')) { console.error(`flag desconocido: ${a}`); usage(); process.exit(2); }
  else { console.error(`argumento inesperado: ${a}`); usage(); process.exit(2); }
}
const initiator = need('--initiator');
const counterparty = need('--counterparty');
const summary = need('--summary');
if (has('--category')) opts.category = need('--category');

const keyPath = (has('--key') ? need('--key') : null)
  ?? process.env.B2B_HM_PRIVATE_KEY_PATH
  ?? join(homedir(), '.config', 'b2b-hm', 'keys', `${initiator}.private.pem`);
if (!existsSync(keyPath)) { console.error(`llave privada no encontrada: ${keyPath} (usa --key <pem> o B2B_HM_PRIVATE_KEY_PATH)`); process.exit(2); }
const privateKeyPem = readFileSync(keyPath, 'utf8');

let result;
try {
  result = createHandshakeRequest({
    initiatorDomain: initiator,
    counterpartyDomain: counterparty,
    counterpartyKeyFingerprint: has('--counterparty-fingerprint') ? need('--counterparty-fingerprint') : null,
    category: opts.category,
    summary,
    publicDisclosure: opts.publicDisclosure,
    prevReceiptHash: has('--prev-receipt-hash') ? need('--prev-receipt-hash') : null,
  }, privateKeyPem);
} catch (e) {
  console.error(`[RECEIPT_INVALID] ${e.message}`);
  process.exit(1);
}

const json = `${JSON.stringify(result.request, null, 2)}\n`;
if (has('--out')) writeFileSync(need('--out'), json);
else process.stdout.write(json);
if (has('--accept-url-out')) writeFileSync(need('--accept-url-out'), `${result.acceptUrl}\n`);
console.error(`receipt_id: ${result.request.receipt_id}`);
console.error(`aceptar en web: ${result.acceptUrl}`);
