#!/usr/bin/env node
// B2B-HM v0.2 (T-216) — verifica un HandshakeReceipt: estructura, ambas firmas
// contra DNS TXT de iniciador y contraparte, huellas y cadena prev_receipt_hash.
import { readFileSync } from 'node:fs';
import { resolveTxt } from 'node:dns/promises';
import { verifyReceipt, auditHandshakes } from './lib/core.js';

function usage() {
  console.error(`Uso: node tools/receipt-verify.js <handshake.json> [opciones]

  --chain <b2b-handshakes.json>  lista publicada para verificar prev_receipt_hash
  --audit                        audita la lista completa (métricas anti-Sybil) en vez de un solo recibo
  --no-dns                       verifica solo estructura/firmas con llaves inyectadas (identidad NO autenticada)
  --json                         salida JSON para agentes

Exit codes: 0 válido · 1 inválido · 2 error de uso/lectura`);
}

const args = process.argv.slice(2);
let input = null;
const opts = { audit: false, noDns: false, json: false, chain: null };
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--help' || a === '-h') { usage(); process.exit(0); }
  else if (a === '--audit') opts.audit = true;
  else if (a === '--no-dns') opts.noDns = true;
  else if (a === '--json') opts.json = true;
  else if (a === '--chain') { if (i === args.length - 1) { console.error('--chain requiere un valor'); process.exit(2); } opts.chain = args[++i]; }
  else if (a.startsWith('--')) { console.error(`flag desconocido: ${a}`); usage(); process.exit(2); }
  else if (!input) input = a;
  else { console.error(`argumento inesperado: ${a}`); usage(); process.exit(2); }
}
if (!input) { usage(); process.exit(2); }

function readJson(path, label) {
  try { return JSON.parse(readFileSync(path, 'utf8')); }
  catch (e) { console.error(`${label}: no se pudo leer/parsear ${path} (${e.message})`); process.exit(2); }
}

const data = readJson(input, opts.audit ? 'lista de recibos' : 'recibo');
const chain = opts.chain ? readJson(opts.chain, 'cadena') : null;
const dnsResolver = opts.noDns ? undefined : async (host) => (await resolveTxt(host)).map((c) => c.join(''));

if (opts.audit) {
  const metrics = await auditHandshakes(Array.isArray(data) ? data : [data], { dns: !opts.noDns, dnsResolver, chain: Array.isArray(chain) ? chain : undefined });
  if (opts.json) console.log(JSON.stringify(metrics, null, 2));
  else console.log(`handshakes: ${metrics.verified_count} verificados · ${metrics.unique_counterparty_count} contrapartes únicas · ${metrics.invalid_count} inválidos (de ${metrics.total})`);
  process.exit(metrics.invalid_count === 0 ? 0 : 1);
}

const result = await verifyReceipt(data, { dns: !opts.noDns, dnsResolver, chain: Array.isArray(chain) ? chain : undefined });
if (opts.json) {
  console.log(JSON.stringify({ valid: result.valid, file: input, errors: result.errors, warnings: result.warnings }, null, 2));
} else if (result.valid) {
  console.log(`✓ recibo válido (B2B-HM-RECEIPT/0.2)${opts.noDns ? ' [SIN verificación DNS — identidad NO autenticada]' : ' [firmas DNS verificadas]'}`);
  for (const w of result.warnings) console.log(`  ⚠ ${w.code}: ${w.message}`);
} else {
  console.log('✗ recibo inválido');
  for (const e of result.errors) console.log(`  ✗ ${e.code}: ${e.message}`);
  for (const w of result.warnings) console.log(`  ⚠ ${w.code}: ${w.message}`);
}
process.exit(result.valid ? 0 : 1);
