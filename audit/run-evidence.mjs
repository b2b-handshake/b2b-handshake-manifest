// Genera audit/evidence/<fecha>.json: resultado de la suite de auditoría + huella SHA-256 de los
// archivos auditados, versión de Node y commit. Cualquiera puede re-ejecutarlo y comparar huellas.
// Uso: node audit/run-evidence.mjs   (código de salida 1 solo si falla un CONTROL; los TODO no fallan)
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const sha = (p) => createHash('sha256').update(readFileSync(p)).digest('hex');
const AUDITED = ['SPEC.md', 'schema/b2b-handshake.schema.json', 'tools/lib/core.js', 'tools/sign.js', 'tools/validate.js', 'tools/keygen.js', 'test-vectors.json', 'package.json',
  'audit/security-privacy.audit.test.js', 'audit/web-endpoint.audit.test.mjs'];
const WEB = ['supabase/functions/notify-b2b-handshake/index.ts', 'supabase/functions/_shared/b2bGuards.ts', 'supabase/migrations/20261211180000_b2b_handshake_requests.sql', 'supabase/migrations/20261212120000_b2b_handshake_retention_90d.sql'];

const r = spawnSync(process.execPath, ['--test', '--test-reporter=tap', 'audit/security-privacy.audit.test.js', 'audit/web-endpoint.audit.test.mjs'], { cwd: ROOT, encoding: 'utf8' });
const cases = [...r.stdout.matchAll(/^(not ok|ok) \d+ - (.+?)(?: # (TODO|SKIP)\b.*)?$/gm)].map((m) => ({
  id: m[2].split(' ')[0], title: m[2], result: m[3] === 'TODO' ? (m[1] === 'ok' ? 'finding-closed' : 'finding-open') : m[3] === 'SKIP' ? 'skipped' : m[1] === 'ok' ? 'pass' : 'FAIL',
}));
const git = (...a) => spawnSync('git', a, { cwd: ROOT, encoding: 'utf8' }).stdout.trim();
const landing = join(ROOT, '..', 'landing');
const evidence = {
  generated_at: new Date().toISOString(), node: process.version, commit: git('rev-parse', 'HEAD') || null,
  summary: Object.fromEntries(['pass', 'FAIL', 'finding-open', 'finding-closed', 'skipped'].map((k) => [k, cases.filter((c) => c.result === k).length])),
  cases,
  sha256: {
    ...Object.fromEntries(AUDITED.filter((f) => existsSync(join(ROOT, f))).map((f) => [f, sha(join(ROOT, f))])),
    ...Object.fromEntries(WEB.filter((f) => existsSync(join(landing, f))).map((f) => [`landing/${f}`, sha(join(landing, f))])),
  },
};
mkdirSync(join(ROOT, 'audit', 'evidence'), { recursive: true });
const out = join(ROOT, 'audit', 'evidence', `${evidence.generated_at.slice(0, 10)}.json`);
writeFileSync(out, `${JSON.stringify(evidence, null, 2)}\n`);
console.log(JSON.stringify(evidence.summary), '→', out);
process.exit(evidence.summary.FAIL > 0 ? 1 : 0);
