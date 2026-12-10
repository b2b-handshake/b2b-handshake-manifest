// Suite B2B-HM/0.1 — node --test, cero dependencias. Llaves efímeras en tmp: nada real se genera aquí.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  applySignature,
  buildDnsTxtValue,
  canonicalStringify,
  computeManifestHash,
  validateManifest,
} from '../tools/lib/core.js';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const tool = (name) => join(ROOT, 'tools', name);
const run = (script, args) => spawnSync(process.execPath, [tool(script), ...args], { encoding: 'utf8', cwd: ROOT });

function baseManifest() {
  return {
    protocol: 'B2B-HM/0.1',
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

test('borrador: el ejemplo baitolab.json no valida ni se puede firmar (placeholders)', () => {
  const dir = tmp();
  const key = genKey(dir);
  const example = join(ROOT, 'examples', 'baitolab.json');
  const v = run('validate.js', [example]);
  assert.equal(v.status, 1);
  assert.match(v.stdout, /DRAFT_PLACEHOLDER/);
  const out = join(dir, 'should-not-exist.json');
  const s = run('sign.js', [example, '--key', key.privatePath, '--out', out]);
  assert.equal(s.status, 1);
  assert.match(s.stderr, /placeholder/);
  assert.equal(existsSync(out), false);
});

test('sign: reemplaza placeholders de trust, pero nunca firma contenido sin confirmar', () => {
  const dir = tmp();
  const keysDir = join(dir, 'keys');
  const kg = run('keygen.js', ['baitolab.cl', '--out-dir', keysDir]);
  assert.equal(kg.status, 0, kg.stderr);
  const example = JSON.parse(readFileSync(join(ROOT, 'examples', 'baitolab.json'), 'utf8'));
  example.needs[0].title = example.needs[0].title.replace('[CONFIRMAR] ', '');
  const input = join(dir, 'baitolab-draft-ok.json');
  const out = join(dir, 'baitolab.signed.json');
  writeFileSync(input, JSON.stringify(example, null, 2));
  // Los placeholders [GENERADO_POR_PICKLE] de trust.* siguen presentes a propósito:
  // son los valores pre-firma que sign.js debe reemplazar.
  const s = run('sign.js', [input, '--key', join(keysDir, 'baitolab.cl.private.pem'), '--out', out]);
  assert.equal(s.status, 0, s.stderr);
  const v = run('validate.js', [out]);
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

test('schema: topes y constantes coinciden con las reglas duras de la SPEC', () => {
  const schema = JSON.parse(readFileSync(join(ROOT, 'schema', 'b2b-handshake.schema.json'), 'utf8'));
  assert.equal(schema.properties.capabilities.maxItems, 5);
  assert.equal(schema.properties.contact_policy.properties.response_sla_hours.maximum, 72);
  assert.equal(schema.properties.governance.properties.capability_lock_days.const, 30);
  assert.equal(schema.properties.governance.properties.relisting_cooldown_days.const, 180);
  assert.ok(schema.required.includes('trust'));
  assert.equal(schema.properties.trust.additionalProperties, false);
});
