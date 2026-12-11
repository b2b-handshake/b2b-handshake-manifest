// Suite B2B-HM/0.1 — node --test, cero dependencias. Llaves efímeras en tmp: nada real se genera aquí.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { generateKeyPairSync, verify as cryptoVerify } from 'node:crypto';
import {
  applySignature,
  buildDnsTxtValue,
  canonicalStringify,
  computeManifestHash,
  parsePublicKeyB64Url,
  validateManifest,
  verifyManifestHashHex,
} from '../tools/lib/core.js';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const tool = (name) => join(ROOT, 'tools', name);
const run = (script, args) => spawnSync(process.execPath, [tool(script), ...args], { encoding: 'utf8', cwd: ROOT });

function baseManifest() {
  return {
    protocol: 'B2B-HM/0.1',
    status: 'published',
    version: '1.0.0',
    published_at: '2026-12-10T17:15:00-03:00',
    expires_at: '2027-03-10T17:15:00-03:00',
    identity: {
      name: 'Ejemplo',
      legal_name: 'Ejemplo SpA',
      domain: 'example.com',
      summary: 'Empresa de ejemplo para tests.',
      location: 'Santiago, Chile',
      timezone: 'America/Santiago',
      languages: ['es'],
      service_scope: ['Chile'],
    },
    capabilities: [
      {
        id: 'servicio-a',
        title: 'Servicio A',
        description: 'Primera capacidad de ejemplo.',
        proofs: [{ type: 'website', url: 'https://example.com/a' }],
        published_since: '2026-12-10',
      },
      {
        id: 'servicio-b',
        title: 'Servicio B',
        description: 'Segunda capacidad de ejemplo.',
        proofs: [{ type: 'website', url: 'https://example.com/b' }],
        published_since: '2026-12-10',
      },
    ],
    needs: [{ id: 'socios', status: 'open', title: 'Buscamos socios', criteria: 'Operación activa en Chile.' }],
    contact_channel: { type: 'web_form', path: '/b2b', close_path: '/b2b/close' },
    contact_policy: {
      response_sla_hours: 24,
      business_hours: 'Mon-Fri 09:00-18:00 America/Santiago',
      allowed_intents: {
        active_need_response: true,
        contextual_pitch: true,
        partnership_inquiry: true,
        newsletters_and_marketing: false,
      },
      cadence_limits: { max_follow_ups: 1, follow_up_delay_days: 7, rejection_cooldown_days: 90 },
      reciprocity_pact: 'Respondemos dentro de 24h hábiles.',
    },
    governance: { capability_lock_days: 30, relisting_cooldown_days: 180 },
    trust: {
      dns_verification_host: '_b2b-hm.example.com',
      public_key: 'ed25519:placeholder',
      manifest_hash: null,
      previous_hash: null,
      signature: null,
      peer_attestations: [],
    },
  };
}

function tmp() {
  return mkdtempSync(join(tmpdir(), 'b2b-hm-test-'));
}

function genKey(dir) {
  const keysDir = join(dir, 'keys');
  const r = run('keygen.js', ['example.com', '--out-dir', keysDir]);
  assert.equal(r.status, 0, r.stderr);
  const m = /p=([A-Za-z0-9_-]+)/.exec(r.stdout);
  assert.ok(m, `keygen no imprimió el TXT esperado:\n${r.stdout}`);
  return {
    dir: keysDir,
    privatePath: join(keysDir, 'example.com.private.pem'),
    publicPath: join(keysDir, 'example.com.public.pem'),
    publicB64: m[1],
  };
}

function signedBase(dir) {
  const key = genKey(dir);
  const signed = applySignature(baseManifest(), { privateKeyPem: readFileSync(key.privatePath, 'utf8') });
  return { key, signed };
}

/** Borrador de trabajo (SPEC §2.1): status draft, trust criptográfico en null, sin firmar. */
function draftBase() {
  const draft = structuredClone(baseManifest());
  draft.status = 'draft';
  draft.trust = {
    dns_verification_host: '_b2b-hm.example.com',
    public_key: null,
    manifest_hash: null,
    previous_hash: null,
    signature: null,
    peer_attestations: [],
  };
  return draft;
}

const codes = (result) => new Set(result.errors.map((e) => e.code));

function reverseKeys(value) {
  if (Array.isArray(value)) return value.map(reverseKeys);
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).reverse().map(([k, v]) => [k, reverseKeys(v)]));
  }
  return value;
}

test('canonización: el hash es independiente del orden de las claves', () => {
  assert.equal(canonicalStringify({ b: 1, a: 2 }), '{"a":2,"b":1}');
  const a = baseManifest();
  assert.equal(computeManifestHash(a), computeManifestHash(reverseKeys(a)));
});

test('keygen: genera par Ed25519, privada 0600, imprime TXT y no sobrescribe sin --force', (t) => {
  if (process.platform === 'win32') t.skip('permisos POSIX no aplican en Windows');
  const dir = tmp();
  const key = genKey(dir);
  assert.ok(existsSync(key.privatePath));
  assert.ok(existsSync(key.publicPath));
  assert.equal(statSync(key.privatePath).mode & 0o777, 0o600);
  const again = run('keygen.js', ['example.com', '--out-dir', key.dir]);
  assert.equal(again.status, 1);
  assert.match(again.stderr, /ya existe una llave privada/);
});

test('round-trip CLI: keygen → sign → validate válido', () => {
  const dir = tmp();
  const key = genKey(dir);
  const input = join(dir, 'manifest.json');
  const out = join(dir, 'signed.json');
  writeFileSync(input, JSON.stringify(baseManifest(), null, 2));
  const s = run('sign.js', [input, '--key', key.privatePath, '--out', out]);
  assert.equal(s.status, 0, s.stderr);
  assert.match(s.stdout, /manifest_hash: sha256:[0-9a-f]{64}/);
  const v = run('validate.js', [out, '--json']);
  assert.equal(v.status, 0, v.stdout);
  assert.equal(JSON.parse(v.stdout).valid, true);
  assert.equal(JSON.parse(readFileSync(out, 'utf8')).status, 'published');
});

test('tamper: modificar el contenido firmado rompe hash/firma', () => {
  const dir = tmp();
  const { signed } = signedBase(dir);
  const tampered = structuredClone(signed);
  tampered.capabilities[0].title = 'Servicio A (alterado)';
  const result = validateManifest(tampered, { at: tampered.published_at });
  assert.equal(result.valid, false);
  assert.ok(codes(result).has('HASH_MISMATCH') || codes(result).has('SIGNATURE_INVALID'));
});

test('core draft/published: el estricto exige published y --draft exige draft', () => {
  const dir = tmp();
  const { signed } = signedBase(dir);
  const draft = draftBase();
  // Estricto sobre un draft sin firma: DRAFT_NOT_PUBLISHED.
  assert.ok(codes(validateManifest(draft, { at: draft.published_at })).has('DRAFT_NOT_PUBLISHED'));
  // Estricto sobre legacy sin status o status fuera de draft/published: STATUS_INVALID (distinto de DRAFT_NOT_PUBLISHED).
  const legacy = structuredClone(draft);
  delete legacy.status;
  const legacyCodes = codes(validateManifest(legacy, { at: legacy.published_at }));
  assert.ok(legacyCodes.has('STATUS_INVALID'), JSON.stringify([...legacyCodes]));
  assert.equal(legacyCodes.has('DRAFT_NOT_PUBLISHED'), false);
  const invalid = structuredClone(draft);
  invalid.status = 'archived';
  const invalidCodes = codes(validateManifest(invalid, { at: invalid.published_at }));
  assert.ok(invalidCodes.has('STATUS_INVALID'), JSON.stringify([...invalidCodes]));
  assert.equal(invalidCodes.has('DRAFT_NOT_PUBLISHED'), false);
  // Draft sobre draft: válido sin firma ni hash (relojes inactivos).
  assert.equal(validateManifest(draft, { draft: true }).valid, true);
  // Draft sobre un published: error de modo.
  assert.ok(codes(validateManifest(signed, { draft: true })).has('DRAFT_EXPECTED'));
});

test('borrador: validate estricto rechaza draft, --draft pasa con warnings y sign exige --approve', () => {
  const dir = tmp();
  const key = genKey(dir);
  const example = JSON.parse(readFileSync(join(ROOT, 'examples', 'baitolab.json'), 'utf8'));
  assert.equal(example.status, 'draft');
  const examplePath = join(dir, 'example.json');
  writeFileSync(examplePath, JSON.stringify(example, null, 2));
  // Estricto: un draft no es publicable.
  const v = run('validate.js', [examplePath]);
  assert.equal(v.status, 1);
  assert.match(v.stdout, /DRAFT_NOT_PUBLISHED/);
  // --draft: el caso cero (sin placeholders) pasa como borrador.
  const vd = run('validate.js', [examplePath, '--draft', '--json']);
  assert.equal(vd.status, 0, vd.stdout);
  const vdJson = JSON.parse(vd.stdout);
  assert.equal(vdJson.valid, true);
  assert.equal(vdJson.mode, 'draft');
  assert.equal(vdJson.status, 'draft');

  // Borrador en construcción: placeholder de contenido, sin standards y proof a la raíz.
  // --draft lo deja pasar con warnings informativos; la firma sigue bloqueada.
  const draft = structuredClone(example);
  draft.needs[0].title = `[CONFIRMAR] ${draft.needs[0].title}`;
  delete draft.standards;
  draft.capabilities[0].proofs[0].url = 'https://baitolab.cl/';
  const draftPath = join(dir, 'draft.json');
  const out = join(dir, 'should-not-exist.json');
  writeFileSync(draftPath, JSON.stringify(draft, null, 2));
  const before = readFileSync(draftPath, 'utf8');
  const vd2 = run('validate.js', [draftPath, '--draft', '--json']);
  assert.equal(vd2.status, 0, vd2.stdout);
  const warningCodes = new Set(JSON.parse(vd2.stdout).warnings.map((w) => w.code));
  assert.ok(warningCodes.has('DRAFT_PLACEHOLDER'), JSON.stringify([...warningCodes]));
  assert.ok(warningCodes.has('STANDARDS_MISSING'), JSON.stringify([...warningCodes]));
  assert.ok(warningCodes.has('ROOT_PROOF_GENERIC'), JSON.stringify([...warningCodes]));
  // sign sobre draft sin --approve: falla, muestra el pre-vuelo y no firma nada.
  const s = run('sign.js', [draftPath, '--key', key.privatePath, '--out', out]);
  assert.equal(s.status, 1);
  assert.match(`${s.stdout}\n${s.stderr}`, /Pre-vuelo/);
  assert.match(`${s.stdout}\n${s.stderr}`, /--approve/);
  assert.equal(existsSync(out), false);
  assert.equal(readFileSync(draftPath, 'utf8'), before);
  // Ni siquiera --approve firma un draft con placeholders de contenido.
  const s2 = run('sign.js', [draftPath, '--key', key.privatePath, '--out', out, '--approve']);
  assert.equal(s2.status, 1);
  assert.match(s2.stderr, /placeholder/);
  assert.equal(existsSync(out), false);
});

test('sign --dry-run: muestra impacto 30d/180d/standards contra --previous sin modificar archivos', () => {
  const dir = tmp();
  const key = genKey(dir);
  const v1 = baseManifest();
  v1.capabilities.forEach((c) => { c.published_since = '2026-01-01'; });
  const v1Path = join(dir, 'v1.json');
  const s1Path = join(dir, 'v1.signed.json');
  writeFileSync(v1Path, JSON.stringify(v1, null, 2));
  const s1 = run('sign.js', [v1Path, '--key', key.privatePath, '--out', s1Path, '--at', '2026-01-01T00:00:00Z']);
  assert.equal(s1.status, 0, s1.stderr);

  // Draft v2: retira servicio-b, suma servicio-c, sin bloque standards.
  const draft = draftBase();
  draft.capabilities = [
    { ...draft.capabilities[0], published_since: '2026-01-01' },
    {
      id: 'servicio-c', title: 'Servicio C', description: 'Capacidad nueva de ejemplo.',
      proofs: [{ type: 'website', url: 'https://example.com/c' }], published_since: '2026-06-01',
    },
  ];
  const draftPath = join(dir, 'b2b-handshake.draft.json');
  writeFileSync(draftPath, JSON.stringify(draft, null, 2));
  const before = readFileSync(draftPath, 'utf8');

  const r = run('sign.js', [draftPath, '--dry-run', '--previous', s1Path]);
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`);
  assert.match(r.stdout, /Ejemplo \(Ejemplo SpA\) — example\.com/);
  assert.match(r.stdout, /SLA de respuesta: 24h hábiles/);
  assert.match(r.stdout, /Canal de contacto: \/b2b \(cierre: \/b2b\/close\)/);
  assert.match(r.stdout, /Entran al lock de 30d \(nuevas\): servicio-c/);
  assert.match(r.stdout, /Entran al cooldown de 180d \(retiradas\): servicio-b/);
  assert.match(r.stdout, /Standards: ⚠ vacío\/ausente/);
  assert.match(r.stdout, /dry-run: no se firmó ni escribió ningún archivo/);
  assert.equal(readFileSync(draftPath, 'utf8'), before);
  assert.equal(existsSync(join(dir, 'b2b-handshake.json')), false);
});

test('sign --approve: promueve draft a published (reemplaza trust) y la validación estricta pasa', () => {
  const dir = tmp();
  const keysDir = join(dir, 'keys');
  const kg = run('keygen.js', ['baitolab.cl', '--out-dir', keysDir]);
  assert.equal(kg.status, 0, kg.stderr);
  const example = JSON.parse(readFileSync(join(ROOT, 'examples', 'baitolab.json'), 'utf8'));
  // Placeholders pre-firma en trust.*: son los valores que --approve debe reemplazar.
  example.trust.public_key = 'ed25519:[GENERADO_POR_PICKLE]';
  example.trust.manifest_hash = 'sha256:[GENERADO_POR_PICKLE]';
  example.trust.signature = 'ed25519:[GENERADO_POR_PICKLE]';
  const input = join(dir, 'baitolab-handshake.draft.json');
  const out = join(dir, 'baitolab.signed.json');
  writeFileSync(input, JSON.stringify(example, null, 2));
  const s = run('sign.js', [input, '--key', join(keysDir, 'baitolab.cl.private.pem'), '--out', out, '--approve']);
  assert.equal(s.status, 0, s.stderr);
  const signed = JSON.parse(readFileSync(out, 'utf8'));
  assert.equal(signed.status, 'published');
  const v = run('validate.js', [out]);
  assert.equal(v.status, 0, v.stdout);
  // La fuente draft queda intacta cuando se firma con --out.
  assert.equal(JSON.parse(readFileSync(input, 'utf8')).status, 'draft');
});

test('sign --approve sin --out: publica el hermano b2b-handshake.json y deja la fuente draft intacta', () => {
  const dir = tmp();
  const key = genKey(dir);
  const draft = draftBase();
  const input = join(dir, 'b2b-handshake.draft.json');
  writeFileSync(input, JSON.stringify(draft, null, 2));
  const s = run('sign.js', [input, '--key', key.privatePath, '--approve', '--at', '2026-12-10T00:00:00Z']);
  assert.equal(s.status, 0, s.stderr);
  assert.match(s.stdout, /fuente draft intacta/);
  const sibling = join(dir, 'b2b-handshake.json');
  assert.ok(existsSync(sibling));
  assert.equal(JSON.parse(readFileSync(sibling, 'utf8')).status, 'published');
  const source = JSON.parse(readFileSync(input, 'utf8'));
  assert.equal(source.status, 'draft');
  assert.equal(source.published_at, draft.published_at);
  const v = run('validate.js', [sibling]);
  assert.equal(v.status, 0, v.stdout);
});

test('reglas duras: SLA, tope de capacidades, TTL, gobernanza y proofs HTTPS', () => {
  const dir = tmp();
  const { signed } = signedBase(dir);
  const at = signed.published_at;

  const sla = structuredClone(signed);
  sla.contact_policy.response_sla_hours = 73;
  assert.ok(codes(validateManifest(sla, { at })).has('SLA_EXCEEDS_72'));

  const many = structuredClone(signed);
  for (let i = 3; i <= 6; i++) {
    many.capabilities.push({
      id: `cap-${i}`, title: `Cap ${i}`, description: 'x',
      proofs: [{ type: 'website', url: 'https://example.com/x' }], published_since: '2026-12-10',
    });
  }
  assert.ok(codes(validateManifest(many, { at })).has('CAPABILITIES_MAX'));

  const ttl = structuredClone(signed);
  ttl.expires_at = '2027-03-11T17:15:00-03:00';
  assert.ok(codes(validateManifest(ttl, { at })).has('TTL_NOT_90D'));

  const gov = structuredClone(signed);
  gov.governance.capability_lock_days = 15;
  assert.ok(codes(validateManifest(gov, { at })).has('GOVERNANCE_LOCK'));

  const proof = structuredClone(signed);
  proof.capabilities[0].proofs[0].url = 'http://example.com/a';
  assert.ok(codes(validateManifest(proof, { at })).has('PROOF_NOT_HTTPS'));
});

test('expiración: pasado el TTL de 90d el manifiesto deja de ser válido', () => {
  const dir = tmp();
  const { signed } = signedBase(dir);
  const result = validateManifest(signed, { at: '2027-03-11T00:00:00Z' });
  assert.equal(result.valid, false);
  assert.ok(codes(result).has('EXPIRED'));
});

test('lock 30d: retirar una capacidad antes de 30 días es violación', () => {
  const dir = tmp();
  const key = genKey(dir);
  const pem = readFileSync(key.privatePath, 'utf8');
  const prev = baseManifest();
  prev.published_at = '2026-11-25T17:15:00-03:00';
  prev.expires_at = '2027-02-23T17:15:00-03:00';
  prev.capabilities.forEach((c) => { c.published_since = '2026-11-25'; });
  const signedPrev = applySignature(prev, { privateKeyPem: pem });

  const current = baseManifest();
  current.capabilities = current.capabilities.filter((c) => c.id === 'servicio-b');
  current.capabilities[0].published_since = '2026-11-25';
  const signedCurrent = applySignature(current, {
    privateKeyPem: pem,
    previousHash: signedPrev.trust.manifest_hash,
  });
  const result = validateManifest(signedCurrent, { previous: signedPrev, at: signedCurrent.published_at });
  assert.ok(codes(result).has('LOCK_VIOLATION_REMOVED'), JSON.stringify(result.errors));
});

test('cooldown 180d: re-publicar un id retirado hace <180d es violación', () => {
  const dir = tmp();
  const { signed } = signedBase(dir);
  const current = structuredClone(signed);
  current.capabilities = [{
    id: 'servicio-retirado', title: 'Volvió', description: 'Re-publicación temprana.',
    proofs: [{ type: 'website', url: 'https://example.com/r' }], published_since: '2026-03-01',
  }];
  const history = [{ removed_capabilities: [{ id: 'servicio-retirado', removed_at: '2026-01-01' }] }];
  // El hash ya no coincide tras el cambio; lo que se afirma aquí es el código de cooldown.
  const result = validateManifest(current, { at: current.published_at, history });
  assert.ok(codes(result).has('COOLDOWN_VIOLATION'), JSON.stringify(result.errors));
});

test('DNS TXT: coincide con la llave pública del manifiesto o falla', () => {
  const dir = tmp();
  const { signed } = signedBase(dir);
  const pubB64 = signed.trust.public_key.slice('ed25519:'.length);
  const ok = validateManifest(signed, { at: signed.published_at, dnsTxt: buildDnsTxtValue(pubB64) });
  assert.equal(ok.valid, true, JSON.stringify(ok.errors));
  const bad = validateManifest(signed, { at: signed.published_at, dnsTxt: 'v=b2b-hm0.1; k=ed25519; p=AAAA' });
  assert.ok(codes(bad).has('DNS_MISMATCH'));
});

test('sign con --history-dir: guarda snapshot y changelog encadenado', () => {
  const dir = tmp();
  const key = genKey(dir);
  const input = join(dir, 'manifest.json');
  const out = join(dir, 'signed.json');
  const historyDir = join(dir, '.well-known', 'b2b-history');
  writeFileSync(input, JSON.stringify(baseManifest(), null, 2));
  const s = run('sign.js', [input, '--key', key.privatePath, '--out', out, '--history-dir', historyDir]);
  assert.equal(s.status, 0, s.stderr);
  const signed = JSON.parse(readFileSync(out, 'utf8'));
  const hashHex = signed.trust.manifest_hash.slice('sha256:'.length);
  assert.ok(existsSync(join(historyDir, `${hashHex}.json`)));
  const changelog = JSON.parse(readFileSync(join(dir, '.well-known', 'b2b-changelog.json'), 'utf8'));
  assert.equal(changelog.length, 1);
  assert.equal(changelog[0].manifest_hash, signed.trust.manifest_hash);
  assert.deepEqual(changelog[0].capabilities, ['servicio-a', 'servicio-b']);
});

test('standards: válido, tope de 10, enums y evidence_url HTTPS', () => {
  const dir = tmp();
  const { signed } = signedBase(dir);
  const at = signed.published_at;
  const entry = { code: 'wcag-2.1-aa', category: 'accessibility', title: 'Accesible', scope: 'Sitio propio', verification: 'automated_web', evidence_url: 'https://example.com/a11y' };
  const withStd = structuredClone(signed);
  withStd.standards = [entry];
  // Sin re-firmar: se afirma sobre los códigos de standards (HASH_MISMATCH por el cambio es esperado).
  const okCodes = codes(validateManifest(withStd, { at }));
  assert.ok(!okCodes.has('STANDARD_CODE') && !okCodes.has('STANDARD_CATEGORY') && !okCodes.has('STANDARD_EVIDENCE_URL'));

  const tooMany = structuredClone(withStd);
  tooMany.standards = Array.from({ length: 11 }, (_, i) => ({ ...entry, code: `std-${i}` }));
  assert.ok(codes(validateManifest(tooMany, { at })).has('STANDARDS_MAX'));

  const badCat = structuredClone(withStd);
  badCat.standards[0].category = 'otra';
  assert.ok(codes(validateManifest(badCat, { at })).has('STANDARD_CATEGORY'));

  const badUrl = structuredClone(withStd);
  badUrl.standards[0].evidence_url = 'http://example.com/a11y';
  assert.ok(codes(validateManifest(badUrl, { at })).has('STANDARD_EVIDENCE_URL'));

  const badVerif = structuredClone(withStd);
  badVerif.standards[0].verification = 'manual';
  assert.ok(codes(validateManifest(badVerif, { at })).has('STANDARD_VERIFICATION'));
});

test('needs: exploratory y paused son estados válidos en v0.1', () => {
  const dir = tmp();
  const key = genKey(dir);
  const m = baseManifest();
  m.needs = [
    { id: 'exploratorio', status: 'exploratory', title: 'En exploración', criteria: 'Criterio.' },
    { id: 'pausado', status: 'paused', title: 'Pausado', criteria: 'Criterio.' },
  ];
  const signed = applySignature(m, { privateKeyPem: readFileSync(key.privatePath, 'utf8') });
  assert.equal(validateManifest(signed, { at: signed.published_at }).valid, true);
});

test('firma: el separador de dominio es obligatorio (b2b-hm-v0.1:)', () => {
  const dir = tmp();
  const { signed } = signedBase(dir);
  const hashHex = signed.trust.manifest_hash.slice('sha256:'.length);
  const pubB64 = signed.trust.public_key.slice('ed25519:'.length);
  const sigB64 = signed.trust.signature.slice('ed25519:'.length);
  assert.equal(verifyManifestHashHex(hashHex, pubB64, sigB64), true);
  const bareOk = cryptoVerify(null, Buffer.from(hashHex, 'utf8'), parsePublicKeyB64Url(pubB64), Buffer.from(sigB64, 'base64url'));
  assert.equal(bareOk, false);
});

test('changelog: eventos capability_added/capability_removed al firmar con --previous', () => {
  const dir = tmp();
  const key = genKey(dir);
  const historyDir = join(dir, '.well-known', 'b2b-history');
  const v1 = baseManifest();
  v1.capabilities.forEach((c) => { c.published_since = '2026-01-01'; });
  const v1Path = join(dir, 'v1.json');
  writeFileSync(v1Path, JSON.stringify(v1, null, 2));
  const s1Path = join(dir, 'v1.signed.json');
  const s1 = run('sign.js', [v1Path, '--key', key.privatePath, '--out', s1Path, '--history-dir', historyDir, '--at', '2026-01-01T00:00:00Z']);
  assert.equal(s1.status, 0, s1.stderr);

  const v2 = structuredClone(v1);
  v2.version = '1.1.0';
  v2.capabilities = v2.capabilities.filter((c) => c.id === 'servicio-a');
  const v2Path = join(dir, 'v2.json');
  writeFileSync(v2Path, JSON.stringify(v2, null, 2));
  const s2Path = join(dir, 'v2.signed.json');
  const s2 = run('sign.js', [v2Path, '--key', key.privatePath, '--out', s2Path, '--previous', s1Path, '--history-dir', historyDir, '--at', '2026-06-01T00:00:00Z']);
  assert.equal(s2.status, 0, s2.stderr);

  const changelog = JSON.parse(readFileSync(join(dir, '.well-known', 'b2b-changelog.json'), 'utf8'));
  assert.equal(changelog.length, 2);
  assert.ok(changelog[0].events.every((e) => e.type === 'capability_added'));
  assert.equal(changelog[0].events.length, 2);
  assert.deepEqual(changelog[1].events, [
    { type: 'capability_removed', capability_id: 'servicio-b', removed_at: '2026-06-01T00:00:00.000Z' },
  ]);
});

test('schema: topes y constantes coinciden con las reglas duras de la SPEC', () => {
  const schema = JSON.parse(readFileSync(join(ROOT, 'schema', 'b2b-handshake.schema.json'), 'utf8'));
  assert.equal(schema.properties.capabilities.maxItems, 5);
  assert.equal(schema.properties.contact_policy.properties.response_sla_hours.maximum, 72);
  assert.equal(schema.properties.governance.properties.capability_lock_days.const, 30);
  assert.equal(schema.properties.governance.properties.relisting_cooldown_days.const, 180);
  assert.ok(schema.required.includes('trust'));
  assert.equal(schema.properties.trust.additionalProperties, false);
  assert.equal(schema.$id, 'urn:b2b-hm:schema:0.1');
  assert.equal(schema.properties.standards.maxItems, 10);
  assert.ok(schema.properties.needs.items.properties.status.enum.includes('exploratory'));
  assert.ok(schema.required.includes('status'));
  assert.deepEqual(schema.properties.status.enum, ['draft', 'published']);
  assert.ok(schema.properties.trust.properties.manifest_hash.anyOf.some((x) => x.type === 'null'));
  assert.ok(schema.properties.trust.properties.signature.anyOf.some((x) => x.type === 'null'));
  assert.ok(schema.properties.published_at.anyOf.some((x) => x.type === 'null'));
  // if/then: published exige fechas y trust criptográfico como strings estrictos (sin null);
  // el null base queda solo para borradores draft.
  assert.equal(schema.if.properties.status.const, 'published');
  assert.deepEqual(schema.if.required, ['status']);
  assert.equal(schema.then.properties.published_at.type, 'string');
  assert.equal(schema.then.properties.published_at.format, 'date-time');
  assert.equal(schema.then.properties.expires_at.type, 'string');
  assert.equal(schema.then.properties.expires_at.format, 'date-time');
  assert.equal(schema.then.properties.trust.properties.public_key.$ref, '#/$defs/ed25519Key');
  assert.equal(schema.then.properties.trust.properties.manifest_hash.$ref, '#/$defs/sha256');
  assert.equal(schema.then.properties.trust.properties.signature.$ref, '#/$defs/ed25519Signature');
  assert.equal(schema.properties.identity.properties.same_as.maxItems, 10);
  assert.equal(schema.properties.identity.properties.same_as.uniqueItems, true);
});

test('identity.same_as: acepta URLs HTTPS únicas y rechaza http, duplicadas o >10', async () => {
  const okDraft = baseManifest();
  okDraft.status = 'draft';
  okDraft.identity.same_as = ['https://www.linkedin.com/company/145352959/', 'https://maps.app.goo.gl/H44a8iH6GVYChP2eA'];
  const resOk = await validateManifest(okDraft, { draft: true });
  assert.equal(resOk.valid, true);

  const badUrl = baseManifest();
  badUrl.status = 'draft';
  badUrl.identity.same_as = ['http://linkedin.com/company/145352959/'];
  const resUrl = await validateManifest(badUrl, { draft: true });
  assert.ok(resUrl.errors.some((e) => e.code === 'IDENTITY_SAME_AS_URL'));

  const dup = baseManifest();
  dup.status = 'draft';
  dup.identity.same_as = ['https://baitolab.cl', 'https://baitolab.cl'];
  const resDup = await validateManifest(dup, { draft: true });
  assert.ok(resDup.errors.some((e) => e.code === 'IDENTITY_SAME_AS_DUPLICATE'));

  const tooMany = baseManifest();
  tooMany.status = 'draft';
  tooMany.identity.same_as = Array.from({ length: 11 }, (_, i) => `https://example.com/${i}`);
  const resMax = await validateManifest(tooMany, { draft: true });
  assert.ok(resMax.errors.some((e) => e.code === 'IDENTITY_SAME_AS_MAX'));
});

// ── Hardening v0.1.1 (T-209 / ART-20261211-b2b-hm-v011-hardening-y-plan-lanzamiento-v1) ──

test('hardening: published_at en el futuro se rechaza (PUBLISHED_IN_FUTURE) con tolerancia de reloj', () => {
  const dir = tmp();
  const { signed, key } = signedBase(dir);
  const publishedMs = Date.parse(signed.published_at);
  // 1 h antes de publicar: fuera de la tolerancia de 5 min.
  const early = validateManifest(signed, { at: new Date(publishedMs - 3_600_000) });
  assert.ok(codes(early).has('PUBLISHED_IN_FUTURE'), JSON.stringify(early.errors));
  // 4 min antes: desfase de reloj tolerado.
  const skewed = validateManifest(signed, { at: new Date(publishedMs - 4 * 60_000) });
  assert.equal(codes(skewed).has('PUBLISHED_IN_FUTURE'), false, JSON.stringify(skewed.errors));
  // Clásico bypass del TTL: firmado "en 2030", válido por años si no se rechaza.
  const future = baseManifest();
  future.published_at = '2030-01-01T00:00:00Z';
  future.expires_at = '2030-04-01T00:00:00Z';
  const signedFuture = applySignature(future, { privateKeyPem: readFileSync(key.privatePath, 'utf8') });
  const resFuture = validateManifest(signedFuture, { at: '2026-12-11T00:00:00Z' });
  assert.ok(codes(resFuture).has('PUBLISHED_IN_FUTURE'), JSON.stringify(resFuture.errors));
  assert.equal(codes(resFuture).has('EXPIRED'), false);
});

test('hardening: additionalProperties:false se aplica en todos los niveles (UNKNOWN_FIELD)', () => {
  const dir = tmp();
  const { signed } = signedBase(dir);
  const at = signed.published_at;
  const cases = [
    ['root', (m) => { m.injected = 'x'; }],
    ['identity', (m) => { m.identity.injected = 'x'; }],
    ['capabilities[]', (m) => { m.capabilities[0].injected = 'x'; }],
    ['proofs[]', (m) => { m.capabilities[0].proofs[0].injected = 'x'; }],
    ['needs[]', (m) => { m.needs[0].injected = 'x'; }],
    ['contact_channel', (m) => { m.contact_channel.injected = 'x'; }],
    ['contact_policy', (m) => { m.contact_policy.injected = 'x'; }],
    ['allowed_intents', (m) => { m.contact_policy.allowed_intents.injected = true; }],
    ['cadence_limits', (m) => { m.contact_policy.cadence_limits.injected = 1; }],
    ['governance', (m) => { m.governance.injected = 1; }],
    ['trust', (m) => { m.trust.injected = 'x'; }],
    ['peer_attestations[]', (m) => {
      m.trust.peer_attestations = [{ domain: 'x.example', manifest_hash: `sha256:${'0'.repeat(64)}`, signature: 'ed25519:AAAA', injected: 1 }];
    }],
  ];
  for (const [label, mutate] of cases) {
    const m = structuredClone(signed);
    mutate(m);
    const res = validateManifest(m, { at });
    assert.ok(codes(res).has('UNKNOWN_FIELD'), `${label}: ${JSON.stringify(res.errors)}`);
  }
  // En draft la forma también es estricta (SPEC §2.1: draft exige la estructura del schema).
  const draft = draftBase();
  draft.identity.injected = 'x';
  assert.ok(codes(validateManifest(draft, { draft: true })).has('UNKNOWN_FIELD'));
});

test('hardening: topes de tamaño total y de strings largos (MANIFEST_TOO_LARGE / STRING_TOO_LONG)', () => {
  const dir = tmp();
  const { signed } = signedBase(dir);
  const at = signed.published_at;

  const longSummary = structuredClone(signed);
  longSummary.identity.summary = 'a'.repeat(1001);
  assert.ok(codes(validateManifest(longSummary, { at })).has('STRING_TOO_LONG'));

  const longDesc = structuredClone(signed);
  longDesc.capabilities[0].description = 'a'.repeat(1001);
  assert.ok(codes(validateManifest(longDesc, { at })).has('STRING_TOO_LONG'));

  const longTitle = structuredClone(signed);
  longTitle.needs[0].title = 'a'.repeat(257);
  assert.ok(codes(validateManifest(longTitle, { at })).has('STRING_TOO_LONG'));

  const huge = structuredClone(signed);
  huge.contact_policy.reciprocity_pact = 'a'.repeat(70_000);
  const hugeCodes = codes(validateManifest(huge, { at }));
  assert.ok(hugeCodes.has('MANIFEST_TOO_LARGE'), JSON.stringify([...hugeCodes]));
  assert.ok(hugeCodes.has('STRING_TOO_LONG'));

  const manyLangs = structuredClone(signed);
  manyLangs.identity.languages = Array.from({ length: 21 }, (_, i) => `lang-${i}`);
  assert.ok(codes(validateManifest(manyLangs, { at })).has('IDENTITY_FIELD'));
});

test('hardening: contact_channel.path rechaza // (protocol-relative), whitespace y backslash', () => {
  const dir = tmp();
  const { signed } = signedBase(dir);
  const at = signed.published_at;
  for (const bad of ['//evil.example/phish', '/b2b con espacios', '/b2b\\evil', 'b2b']) {
    const m = structuredClone(signed);
    m.contact_channel.path = bad;
    assert.ok(codes(validateManifest(m, { at })).has('CONTACT_CHANNEL_PATH'), bad);
  }
  const badClose = structuredClone(signed);
  badClose.contact_channel.close_path = '//evil.example/close';
  assert.ok(codes(validateManifest(badClose, { at })).has('CONTACT_CHANNEL_PATH'));
  const ok = structuredClone(signed);
  ok.contact_channel.path = '/b2b?via=qr';
  assert.equal(codes(validateManifest(ok, { at })).has('CONTACT_CHANNEL_PATH'), false);
});

test('hardening: parsePublicKeyB64Url exige asymmetricKeyType ed25519', () => {
  const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const derB64 = publicKey.export({ format: 'der', type: 'spki' }).toString('base64url');
  assert.throws(() => parsePublicKeyB64Url(derB64), /Ed25519/);
  // Y una llave Ed25519 legítima sí pasa.
  const ed = generateKeyPairSync('ed25519');
  const edB64 = ed.publicKey.export({ format: 'der', type: 'spki' }).toString('base64url');
  assert.equal(parsePublicKeyB64Url(edB64).asymmetricKeyType, 'ed25519');
});

test('hardening: DNS multi-TXT en rotación — basta que un registro coincida (SPEC §8)', () => {
  const dir = tmp();
  const { signed } = signedBase(dir);
  const pubB64 = signed.trust.public_key.slice('ed25519:'.length);
  const good = buildDnsTxtValue(pubB64);
  const bad = 'v=b2b-hm0.1; k=ed25519; p=AAAA';
  const at = signed.published_at;
  // K1 (vieja, no coincide) + K2 (vigente, coincide): válido.
  assert.equal(validateManifest(signed, { at, dnsTxts: [bad, good] }).valid, true);
  // Registros ajenos (SPF) en el mismo host se ignoran.
  assert.equal(validateManifest(signed, { at, dnsTxts: ['v=spf1 -all', good] }).valid, true);
  // Ninguno coincide: DNS_MISMATCH.
  const none = validateManifest(signed, { at, dnsTxts: [bad, 'v=b2b-hm0.1; k=ed25519; p=BBBB'] });
  assert.ok(codes(none).has('DNS_MISMATCH'), JSON.stringify(none.errors));
  // Versión distinta en todos los candidatos: DNS_VERSION.
  const wrongVer = validateManifest(signed, { at, dnsTxts: [`v=otra; k=ed25519; p=${pubB64}`] });
  assert.ok(codes(wrongVer).has('DNS_VERSION'), JSON.stringify(wrongVer.errors));
});

test('hardening: originHost debe coincidir con identity.domain (ORIGIN_MISMATCH)', () => {
  const dir = tmp();
  const { signed } = signedBase(dir);
  const at = signed.published_at;
  assert.equal(codes(validateManifest(signed, { at, originHost: 'example.com' })).has('ORIGIN_MISMATCH'), false);
  assert.equal(codes(validateManifest(signed, { at, originHost: 'EXAMPLE.COM' })).has('ORIGIN_MISMATCH'), false);
  assert.equal(codes(validateManifest(signed, { at, originHost: 'example.com.' })).has('ORIGIN_MISMATCH'), false);
  assert.ok(codes(validateManifest(signed, { at, originHost: 'otro.com' })).has('ORIGIN_MISMATCH'));
  // Subdominio del emisor no es el emisor: coincidencia exacta.
  assert.ok(codes(validateManifest(signed, { at, originHost: 'www.example.com' })).has('ORIGIN_MISMATCH'));
});

test('hardening CLI: sin --dns la salida dice identidad NO autenticada; --origin-host exige origen', () => {
  const dir = tmp();
  const { signed } = signedBase(dir);
  const out = join(dir, 'signed.json');
  writeFileSync(out, JSON.stringify(signed, null, 2));

  const human = run('validate.js', [out]);
  assert.equal(human.status, 0, human.stdout);
  assert.match(human.stdout, /SIN verificación DNS — identidad NO autenticada/);
  assert.match(human.stdout, /DNS_NOT_VERIFIED/);
  assert.doesNotMatch(human.stdout, /^✓ válido \(B2B-HM\/0\.1\):/m);

  const json = run('validate.js', [out, '--json']);
  assert.equal(json.status, 0, json.stdout);
  const parsed = JSON.parse(json.stdout);
  assert.equal(parsed.valid, true);
  assert.equal(parsed.dns_verified, false);
  assert.ok(parsed.warnings.some((w) => w.code === 'DNS_NOT_VERIFIED'));

  const wrongOrigin = run('validate.js', [out, '--origin-host', 'otro.com']);
  assert.equal(wrongOrigin.status, 1);
  assert.match(wrongOrigin.stdout, /ORIGIN_MISMATCH/);

  const urlOrigin = run('validate.js', [out, '--origin-host', 'https://example.com/.well-known/b2b-handshake.json', '--json']);
  assert.equal(urlOrigin.status, 0, urlOrigin.stdout);
  assert.equal(JSON.parse(urlOrigin.stdout).origin_host, 'example.com');
});

test('hardening keygen: default fuera del CWD (~/.config/b2b-hm/keys, dir 0700) y advertencia si cae en el repo', (t) => {
  if (process.platform === 'win32') t.skip('permisos POSIX no aplican en Windows');
  const home = tmp();
  const env = { ...process.env, HOME: home, XDG_CONFIG_HOME: join(home, '.config') };
  const def = spawnSync(process.execPath, [tool('keygen.js'), 'example.com'], { encoding: 'utf8', cwd: ROOT, env });
  assert.equal(def.status, 0, def.stderr);
  const priv = join(home, '.config', 'b2b-hm', 'keys', 'example.com.private.pem');
  assert.ok(existsSync(priv), `privada no creada en el default seguro: ${priv}`);
  assert.equal(statSync(priv).mode & 0o777, 0o600);
  assert.equal(statSync(join(home, '.config', 'b2b-hm', 'keys')).mode & 0o777, 0o700);

  const cwd = tmp();
  const inside = spawnSync(process.execPath, [tool('keygen.js'), 'example.com', '--out-dir', './keys'], { encoding: 'utf8', cwd, env });
  assert.equal(inside.status, 0, inside.stderr);
  assert.match(inside.stderr, /advertencia/);
});

test('schema v0.1.1: topes de strings/listas y pattern de path anti protocol-relative en sincronía con core', () => {
  const schema = JSON.parse(readFileSync(join(ROOT, 'schema', 'b2b-handshake.schema.json'), 'utf8'));
  assert.equal(schema.properties.identity.properties.summary.maxLength, 1000);
  assert.equal(schema.properties.identity.properties.languages.maxItems, 20);
  assert.equal(schema.properties.capabilities.items.properties.description.maxLength, 1000);
  assert.equal(schema.properties.capabilities.items.properties.title.maxLength, 256);
  assert.equal(schema.properties.needs.items.properties.criteria.maxLength, 1000);
  assert.equal(schema.properties.contact_policy.properties.reciprocity_pact.maxLength, 1000);
  const pathRe = new RegExp(schema.properties.contact_channel.properties.path.pattern);
  assert.equal(pathRe.test('/b2b'), true);
  assert.equal(pathRe.test('//evil.example'), false);
  assert.equal(pathRe.test('/b2b con espacio'), false);
});

test('compat v0.1.1+same_as: manifiesto firmado con identity.same_as valida en estricto y draft', () => {
  const dir = tmp();
  const { key } = signedBase(dir);
  const m = baseManifest();
  m.identity.same_as = ['https://www.linkedin.com/company/ejemplo/', 'https://github.com/ejemplo'];
  const signed = applySignature(m, { privateKeyPem: readFileSync(key.privatePath, 'utf8') });
  const res = validateManifest(signed, { at: signed.published_at });
  assert.equal(res.valid, true, JSON.stringify(res.errors));
  // Un campo desconocido junto a same_as sigue rechazándose (la forma estricta no se relaja).
  const bad = structuredClone(signed);
  bad.identity.injected = 'x';
  assert.ok(codes(validateManifest(bad, { at: signed.published_at })).has('UNKNOWN_FIELD'));
});
