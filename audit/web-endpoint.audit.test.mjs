// Auditoría de seguridad y privacidad — implementación web de referencia de B2B-HM (Baitolab).
// Alcance: Edge Function notify-b2b-handshake + _shared/b2bGuards.ts + migración b2b_handshake_requests.
// Solo corre dentro del monorepo Baitolab (si no existe internal/landing, se omite: el paquete
// público del protocolo no incluye el sitio de Baitolab). Misma convención que
// security-privacy.audit.test.js: control = pasa; { todo } = hallazgo abierto; ACEPTADO = caracterización.
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

const LANDING = fileURLToPath(new URL('../../landing/', import.meta.url));
const skip = existsSync(join(LANDING, 'supabase')) ? false : 'internal/landing no disponible (repo público del protocolo)';
const read = (rel) => readFileSync(join(LANDING, rel), 'utf8');
const guards = skip ? null : await import(pathToFileURL(join(LANDING, 'supabase/functions/_shared/b2bGuards.ts')).href);

const migrationsDir = join(LANDING, 'supabase/migrations');
const allMigrations = () => (skip ? '' : readdirSync(migrationsDir).filter((f) => f.endsWith('.sql')).map((f) => readFileSync(join(migrationsDir, f), 'utf8')).join('\n'));

test('W1 control (privacidad): tabla con RLS, sin policies/grants para anon|authenticated y sin IP en claro', { skip }, () => {
  const sql = read('supabase/migrations/20261211180000_b2b_handshake_requests.sql');
  assert.match(sql, /enable row level security/i);
  assert.doesNotMatch(sql, /create\s+policy/i);
  assert.doesNotMatch(sql, /grant\s+.*\s+to\s+(anon|authenticated|public)/i);
  assert.match(sql, /client_ip_hash\s+text/);
  assert.doesNotMatch(sql, /\b(client_ip|ip_address|ip)\s+(text|inet)\b/i);
});

test('W2 control (anti-backscatter): el único destinatario es el buzón propio; ningún campo del formulario llega a to_email', { skip }, () => {
  const src = read('supabase/functions/notify-b2b-handshake/index.ts');
  const toEmails = [...src.matchAll(/to_email:\s*([^,;\n]+)[,\n]/g)].map((m) => m[1].trim()).filter((t) => t !== 'string');
  assert.ok(toEmails.length >= 2);
  assert.ok(toEmails.every((t) => t === 'NOTIFY_TO'), `to_email dinámico: ${toEmails}`);
  assert.match(src, /const NOTIFY_TO = "notificaciones@baitolab\.cl"/);
  assert.doesNotMatch(src, /payload\??\.(email|to|reply_?to|from)\b/);
  assert.doesNotMatch(src, /api\.resend|RESEND_API|from "resend/i);
});

test('W3 control (HTML/headers): todo valor del formulario se escapa; asunto solo con intent de lista blanca y dominio validado', { skip }, () => {
  const src = read('supabase/functions/notify-b2b-handshake/index.ts');
  assert.match(src, /ALLOWED_INTENTS = new Set\(\[/);
  assert.match(src, /escapeHtml\(fields\.message\)/);
  assert.match(src, /const subject = `\[B2B-HM\] \$\{fields\.reqId\} — \$\{fields\.intent\} desde \$\{fields\.fromDomain\}`/);
  assert.match(src, /REQ_ID_RE = \/\^req_\\d\{8\}_\[0-9a-f\]\{6\}\$\//);
});

test('W4 control (DoS): body acotado por streaming aunque Content-Length mienta; rate-limit 5/h por IP y 429 con Retry-After', { skip }, async () => {
  const big = new ReadableStream({ start(c) { c.enqueue(new Uint8Array(5000)); c.enqueue(new Uint8Array(5000)); c.close(); } });
  assert.equal((await guards.readBodyCapped(big, guards.B2B_MAX_BODY_BYTES)).ok, false);
  let now = 0;
  const lim = new guards.SlidingWindowLimiter(() => now);
  for (let i = 0; i < guards.B2B_IP_LIMIT_PER_HOUR; i++) { assert.equal(lim.check('ip:1', 5, 3_600_000).allowed, true); lim.record('ip:1', 3_600_000); }
  const blocked = lim.check('ip:1', 5, 3_600_000);
  assert.equal(blocked.allowed, false);
  assert.ok(blocked.retryAfterSec >= 1);
  now = 3_600_001;
  assert.equal(lim.check('ip:1', 5, 3_600_000).allowed, true);
});

test('W5 ACEPTADO (limitación declarada en SPEC §6): cf-connecting-ip lo controla el cliente si el Edge es alcanzable sin pasar por Cloudflare → rate-limit por IP evadible', { skip }, () => {
  const h = (ip) => ({ get: (n) => (n === 'cf-connecting-ip' ? ip : null) });
  assert.notEqual(guards.extractClientIp(h('1.1.1.1')), guards.extractClientIp(h('1.1.1.2')));
  // Un valor no-IP no se acepta como clave (no se puede inyectar texto arbitrario en claves/logs).
  assert.equal(guards.extractClientIp(h('1.1.1.1\nX: y')), 'unknown');
});

test('W6 ACEPTADO (limitación declarada en SPEC §6): fromDomain/sender_domain no están autenticados — un tercero puede quemar el cupo 3/día de un dominio ajeno', { skip }, () => {
  let now = 0;
  const lim = new guards.SlidingWindowLimiter(() => now);
  for (let i = 0; i < guards.B2B_DOMAIN_LIMIT_PER_DAY; i++) lim.record('domain:victima.cl', guards.B2B_DOMAIN_WINDOW_MS);
  assert.equal(lim.check('domain:victima.cl', guards.B2B_DOMAIN_LIMIT_PER_DAY, guards.B2B_DOMAIN_WINDOW_MS).allowed, false);
});

test('W7 HALLAZGO H-03b: el filtro de texto del formulario deja pasar \\r y los mismos invisibles que R16 (líneas falsas / smuggling en el correo interno)', { skip, todo: 'H-03: alinear hasForbiddenTextChars con la lista ampliada de R16 y rechazar \\r' }, () => {
  const cand = ['\r', '\u061c', '\u00ad', '\u2028', '\u2029', '\u180e', '\u034f', '\u3164', '\u{e0100}'];
  const aceptados = cand.filter((c) => !guards.hasForbiddenTextChars(`a${c}b`)).map((c) => `U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}`);
  assert.deepEqual(aceptados, []);
});

test('W8 HALLAZGO H-09 (privacidad, Ley 21.719): sin retención automática del texto libre/PII en b2b_handshake_requests', { skip, todo: 'H-09: job de borrado (p. ej. pg_cron 90d) o anonimización de message/signature/from_domain' }, () => {
  const all = allMigrations();
  assert.match(all, /(delete\s+from\s+public\.b2b_handshake_requests|cron\.schedule\([^)]*b2b_handshake)/i);
});

test('W9 HALLAZGO H-10: /b2b/close acepta cualquier REQ-ID bien formado sin verificar que exista ni validar la firma (cierre suplantable)', { skip, todo: 'H-10: consultar b2b_handshake_requests por req_id y/o verificar la firma antes de aceptar un close' }, () => {
  const src = read('supabase/functions/notify-b2b-handshake/index.ts');
  assert.match(src, /from\("b2b_handshake_requests"\)\s*\.select/);
});

test('W10 HALLAZGO H-11: el HMAC de la IP usa la service_role key como clave (reuso de secreto de máximo privilegio)', { skip, todo: 'H-11: secreto dedicado B2B_IP_HMAC_SECRET con rotación independiente' }, () => {
  const src = read('supabase/functions/notify-b2b-handshake/index.ts');
  assert.doesNotMatch(src, /hmacSha256Hex\(serviceRoleKey/);
});
