// Suite B2B-HM v0.2 (T-216) — node --test, cero dependencias de red:
// DNS y fetch se inyectan como stubs; llaves efímeras en memoria/tmp.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  acceptHandshakeRequest,
  auditHandshakes,
  buildDnsTxtValue,
  canonicalStringify,
  computeReceiptHash,
  createHandshakeRequest,
  decodeAcceptPayload,
  discoverManifest,
  keyFingerprintFromPrivatePem,
  publicKeyB64UrlFromPrivatePem,
  receiptSigningPayload,
  validateReceiptStructure,
  verifyReceipt,
  verifyReceiptSignature,
} from '../tools/lib/core.js';
import { handleRequest } from '../packages/mcp-server/server.js';

const ROOT = fileURLToPath(new URL('..', import.meta.url));

function makeParty(domain) {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const pub = publicKeyB64UrlFromPrivatePem(pem);
  return { domain, pem, pub, fingerprint: keyFingerprintFromPrivatePem(pem), txt: buildDnsTxtValue(pub) };
}

const dnsFrom = (parties) => async (host) => {
  const party = parties.find((p) => host === `_b2b-hm.${p.domain}`);
  return party ? [party.txt] : [];
};

function fetchRouter(routes) {
  return async (url) => {
    const route = routes[String(url)];
    if (!route) return { ok: false, status: 404, url: String(url), text: async () => 'not found', arrayBuffer: async () => new TextEncoder().encode('not found').buffer };
    const body = typeof route.body === 'string' ? route.body : JSON.stringify(route.body);
    return {
      ok: route.status === undefined || route.status < 400,
      status: route.status ?? 200,
      url: String(url),
      text: async () => body,
      arrayBuffer: async () => new TextEncoder().encode(body).buffer,
    };
  };
}

const simpleManifest = (domain) => ({ protocol: 'B2B-HM/0.1', identity: { domain } });

test('v0.2 discover Nivel 1: /.well-known/b2b-handshake.json', async () => {
  const party = makeParty('example.com');
  const out = await discoverManifest('Example.com', {
    fetchImpl: fetchRouter({ 'https://example.com/.well-known/b2b-handshake.json': { body: simpleManifest('example.com') } }),
    dnsResolver: dnsFrom([party]),
  });
  assert.equal(out.level, 1);
  assert.equal(out.method, 'well-known');
  assert.deepEqual(out.manifest, simpleManifest('example.com'));
  assert.equal(out.dnsTxts[0], party.txt);
});

test('v0.2 discover Nivel 2: manifest_url en TXT DNS con almacenamiento externo', async () => {
  const party = makeParty('example.com');
  const txt = buildDnsTxtValue(party.pub, undefined, 'https://storage.example.net/m.json');
  const out = await discoverManifest('example.com', {
    fetchImpl: fetchRouter({ 'https://storage.example.net/m.json': { body: simpleManifest('example.com') } }),
    dnsResolver: async () => [txt],
  });
  assert.equal(out.level, 2);
  assert.equal(out.method, 'dns-manifest-url');
});

test('v0.2 discover Nivel 2 anti-SSRF: manifest_url a IP link-local se bloquea', async () => {
  const party = makeParty('example.com');
  const txt = buildDnsTxtValue(party.pub, undefined, 'http://169.254.169.254/latest/meta-data');
  await assert.rejects(
    () => discoverManifest('example.com', { fetchImpl: fetchRouter({}), dnsResolver: async () => [txt] }),
    /SSRF_BLOCKED/,
  );
});

test('v0.2 discover Nivel 0 embebido: <script type="application/b2b-handshake+json">', async () => {
  const embedded = { ...simpleManifest('example.com'), trust: { public_key: null, signature: null, verification_level: 'level-0' } };
  const html = `<html><head><script type="application/b2b-handshake+json" id="b2b-handshake-manifest">${JSON.stringify(embedded)}</script></head></html>`;
  const out = await discoverManifest('example.com', {
    fetchImpl: fetchRouter({ 'https://example.com/': { body: html } }),
    dnsResolver: async () => [],
  });
  assert.equal(out.level, 0);
  assert.equal(out.method, 'embedded-script');
  assert.equal(out.manifest.identity.domain, 'example.com');
});

test('v0.2 discover Nivel 0 link: <link rel="b2b-handshake"> en el mismo dominio', async () => {
  const html = '<html><head><link rel="b2b-handshake" type="application/json" href="https://example.com/b2b-handshake.json"></head></html>';
  const out = await discoverManifest('example.com', {
    fetchImpl: fetchRouter({
      'https://example.com/': { body: html },
      'https://example.com/b2b-handshake.json': { body: simpleManifest('example.com') },
    }),
    dnsResolver: async () => [],
  });
  assert.equal(out.level, 0);
  assert.equal(out.method, 'link');
});

test('v0.2 discover Nivel 0 anti-SSRF: <link> a loopback se bloquea', async () => {
  const html = '<html><head><link rel="b2b-handshake" href="https://127.0.0.1/x.json"></head></html>';
  await assert.rejects(
    () => discoverManifest('example.com', { fetchImpl: fetchRouter({ 'https://example.com/': { body: html } }), dnsResolver: async () => [] }),
    /SSRF_BLOCKED/,
  );
});

function roundtripParties() {
  const ini = makeParty('example-a.com');
  const cp = makeParty('example-b.com');
  return { ini, cp, dnsResolver: dnsFrom([ini, cp]) };
}

function makeReceipt(ini, cp, dnsResolver, extra = {}) {
  const { request } = createHandshakeRequest({
    initiatorDomain: ini.domain,
    counterpartyDomain: cp.domain,
    counterpartyKeyFingerprint: cp.fingerprint,
    category: 'partnership',
    summary: 'Alianza comercial verificada entre ambas partes.',
    publicDisclosure: true,
    ...extra,
  }, ini.pem);
  return acceptHandshakeRequest(request, cp.pem, { dnsResolver });
}

test('v0.2 flujo 2 pasos: create -> encode/decode #accept -> accept -> verify válido', async () => {
  const { ini, cp, dnsResolver } = roundtripParties();
  const { request, acceptUrl, acceptPayload } = createHandshakeRequest({
    initiatorDomain: ini.domain, counterpartyDomain: cp.domain,
    counterpartyKeyFingerprint: cp.fingerprint, category: 'partnership',
    summary: 'Alianza comercial verificada entre ambas partes.',
  }, ini.pem);
  assert.equal(request.protocol, 'B2B-HM-REQUEST/0.2');
  assert.equal(request.signatures.counterparty_sig, null);
  assert.ok(acceptUrl.startsWith('#accept='));
  assert.deepEqual(decodeAcceptPayload(acceptPayload), request);
  assert.deepEqual(decodeAcceptPayload(acceptUrl), request);
  const receipt = await acceptHandshakeRequest(request, cp.pem, { dnsResolver });
  assert.equal(receipt.protocol, 'B2B-HM-RECEIPT/0.2');
  assert.equal(receipt.counterparty.key_fingerprint, cp.fingerprint);
  assert.match(receipt.signatures.initiator_sig, /^[A-Za-z0-9_-]{86}$/);
  assert.match(receipt.signatures.counterparty_sig, /^[A-Za-z0-9_-]{86}$/);
  const res = await verifyReceipt(receipt, { dnsResolver });
  assert.equal(res.valid, true, JSON.stringify(res.errors));
});

test('v0.2 verify: manipular summary invalida ambas firmas', async () => {
  const { ini, cp, dnsResolver } = roundtripParties();
  const receipt = await makeReceipt(ini, cp, dnsResolver);
  const tampered = structuredClone(receipt);
  tampered.summary = 'Resumen adulterado por un tercero.';
  const res = await verifyReceipt(tampered, { dnsResolver });
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.code === 'INITIATOR_SIG_INVALID'));
  assert.ok(res.errors.some((e) => e.code === 'COUNTERPARTY_SIG_INVALID'));
});

test('v0.2 verify: llave DNS suplantada del iniciador invalida el recibo', async () => {
  const { ini, cp, dnsResolver } = roundtripParties();
  const receipt = await makeReceipt(ini, cp, dnsResolver);
  const attacker = makeParty('example-a.com');
  const evil = dnsFrom([attacker, cp]);
  const res = await verifyReceipt(receipt, { dnsResolver: evil });
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.code === 'INITIATOR_SIG_INVALID'));
});

test('v0.2 verify: huella declarada que no calza con la llave DNS se rechaza', async () => {
  const { ini, cp, dnsResolver } = roundtripParties();
  const receipt = await makeReceipt(ini, cp, dnsResolver);
  const other = makeParty('example-c.com');
  const forged = structuredClone(receipt);
  forged.counterparty.key_fingerprint = other.fingerprint;
  const res = await verifyReceipt(forged, { dnsResolver });
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.code === 'FINGERPRINT_MISMATCH'));
});

test('v0.2 cadena prev_receipt_hash: válida con historial, rota sin él', async () => {
  const { ini, cp, dnsResolver } = roundtripParties();
  const r1 = await makeReceipt(ini, cp, dnsResolver, { receiptId: 'aaaaaaaa-1111-4111-8111-111111111111' });
  const r2 = await makeReceipt(ini, cp, dnsResolver, {
    receiptId: 'bbbbbbbb-2222-4222-8222-222222222222',
    prevReceiptHash: computeReceiptHash(r1),
  });
  assert.equal((await verifyReceipt(r2, { dnsResolver, chain: [r1] })).valid, true);
  const broken = await verifyReceipt(r2, { dnsResolver, chain: [] });
  assert.equal(broken.valid, false);
  assert.ok(broken.errors.some((e) => e.code === 'CHAIN_PREV_NOT_FOUND'));
});

test('v0.2 rechazo neutral: una solicitud sin aceptar no es recibo ni marca negativa', async () => {
  const { ini, cp } = roundtripParties();
  const { request } = createHandshakeRequest({
    initiatorDomain: ini.domain, counterpartyDomain: cp.domain, category: 'proposal-answered',
    summary: 'Propuesta respondida y ejecutada.',
  }, ini.pem);
  const asReceipt = validateReceiptStructure(request, { expect: 'receipt' });
  assert.equal(asReceipt.valid, false);
  assert.ok(asReceipt.errors.some((e) => e.code === 'UNSUPPORTED_PROTOCOL'));
  const verified = await verifyReceipt(request, { dnsResolver: dnsFrom([ini, cp]) });
  assert.equal(verified.valid, false);
  assert.ok(verified.errors.some((e) => e.code === 'RECEIPT_INCOMPLETE'));
  // Neutralidad: sin co-firma no existe recibo; auditar una lista vacía da ceros, sin penalización.
  assert.deepEqual(await auditHandshakes([], {}), { total: 0, verified_count: 0, invalid_count: 0, unique_counterparties: [], unique_counterparty_count: 0 });
});

test('v0.2 métricas anti-Sybil: verified_count, unique_counterparties, invalid_count', async () => {
  const ini = makeParty('example-a.com');
  const cpB = makeParty('example-b.com');
  const cpC = makeParty('example-c.com');
  const dnsResolver = dnsFrom([ini, cpB, cpC]);
  const r1 = await makeReceipt(ini, cpB, dnsResolver, { receiptId: 'aaaaaaaa-1111-4111-8111-111111111111' });
  const r2 = await makeReceipt(ini, cpC, dnsResolver, { receiptId: 'cccccccc-3333-4333-8333-333333333333' });
  const bad = structuredClone(r1);
  bad.summary = 'Manipulado.';
  const metrics = await auditHandshakes([r1, r2, bad], { dnsResolver });
  assert.equal(metrics.verified_count, 2);
  assert.equal(metrics.invalid_count, 1);
  assert.equal(metrics.unique_counterparty_count, 2);
  assert.deepEqual(metrics.unique_counterparties, ['example-b.com', 'example-c.com']);
});

test('v0.2 vectores JCS/Ed25519 fijados en test-vectors-v0.2.json', async () => {
  const data = JSON.parse(readFileSync(join(ROOT, 'test-vectors-v0.2.json'), 'utf8'));
  const v = data.vectors[0];
  assert.equal(v.expected_valid, true);
  assert.equal(canonicalStringify(receiptSigningPayload(v.receipt)), v.signing_payload_canonical);
  assert.equal(computeReceiptHash(v.receipt), v.receipt_hash);
  assert.equal(verifyReceiptSignature(v.receipt, v.initiator_public_key_b64url, v.receipt.signatures.initiator_sig), true);
  assert.equal(verifyReceiptSignature(v.receipt, v.counterparty_public_key_b64url, v.receipt.signatures.counterparty_sig), true);
});

test('v0.2 MCP: tools/list, create sin exponer llave, accept exige confirmación humana', async () => {
  const { ini, cp, dnsResolver } = roundtripParties();
  const dir = mkdtempSync(join(tmpdir(), 'b2b-hm-v02-mcp-'));
  const keyPath = join(dir, 'example-a.com.private.pem');
  writeFileSync(keyPath, ini.pem, { mode: 0o600 });
  const ctx = { env: { B2B_HM_PRIVATE_KEY_PATH: keyPath, B2B_HM_DOMAIN: ini.domain }, dnsResolver };

  const list = await handleRequest({ jsonrpc: '2.0', id: 1, method: 'tools/list' }, ctx);
  assert.deepEqual(list.result.tools.map((t) => t.name), [
    'verify_b2b_domain', 'check_prospect_fit', 'create_handshake_request', 'accept_handshake_request',
  ]);

  const created = await handleRequest({
    jsonrpc: '2.0', id: 2, method: 'tools/call',
    params: { name: 'create_handshake_request', arguments: { counterpartyDomain: cp.domain, category: 'partnership', summary: 'Alianza vía MCP.' } },
  }, ctx);
  const createdData = JSON.parse(created.result.content[0].text);
  assert.equal(createdData.request.initiator.domain, ini.domain);
  assert.ok(createdData.acceptUrl.startsWith('#accept='));
  assert.ok(!JSON.stringify(createdData).includes('PRIVATE KEY'), 'la llave privada jamás viaja al LLM');

  const unconfirmed = await handleRequest({
    jsonrpc: '2.0', id: 3, method: 'tools/call',
    params: { name: 'accept_handshake_request', arguments: { request: createdData.request } },
  }, { env: { B2B_HM_PRIVATE_KEY_PATH: keyPath }, dnsResolver });
  const unconfirmedData = JSON.parse(unconfirmed.result.content[0].text);
  assert.equal(unconfirmedData.status, 'awaiting_confirmation');
  assert.ok(!JSON.stringify(unconfirmedData).includes('counterparty_sig'));

  const cpKeyPath = join(dir, 'example-b.com.private.pem');
  writeFileSync(cpKeyPath, cp.pem, { mode: 0o600 });
  const confirmed = await handleRequest({
    jsonrpc: '2.0', id: 4, method: 'tools/call',
    params: { name: 'accept_handshake_request', arguments: { request: createdData.request, userConfirmed: true } },
  }, { env: { B2B_HM_PRIVATE_KEY_PATH: cpKeyPath }, dnsResolver });
  const confirmedData = JSON.parse(confirmed.result.content[0].text);
  assert.equal(confirmedData.status, 'accepted');
  assert.equal((await verifyReceipt(confirmedData.receipt, { dnsResolver })).valid, true);
});

test('v0.2 CLI: receipt-create -> receipt-accept (con --confirm-human) -> receipt-verify --no-dns', () => {
  const { ini, cp } = roundtripParties();
  const dir = mkdtempSync(join(tmpdir(), 'b2b-hm-v02-cli-'));
  const iniKey = join(dir, 'ini.pem');
  const cpKey = join(dir, 'cp.pem');
  writeFileSync(iniKey, ini.pem, { mode: 0o600 });
  writeFileSync(cpKey, cp.pem, { mode: 0o600 });
  const reqPath = join(dir, 'request.json');
  const hsPath = join(dir, 'handshake.json');
  const run = (script, args) => spawnSync(process.execPath, [join(ROOT, 'tools', script), ...args], { encoding: 'utf8', cwd: ROOT });

  const created = run('receipt-create.js', ['--initiator', ini.domain, '--counterparty', cp.domain, '--category', 'partnership', '--summary', 'Alianza vía CLI.', '--key', iniKey, '--out', reqPath]);
  assert.equal(created.status, 0, created.stderr);

  const unconfirmed = run('receipt-accept.js', [reqPath, '--key', cpKey, '--initiator-pubkey', ini.pub, '--out', hsPath]);
  assert.equal(unconfirmed.status, 2);
  assert.match(unconfirmed.stderr, /CONFIRMATION_REQUIRED/);

  const accepted = run('receipt-accept.js', [reqPath, '--key', cpKey, '--initiator-pubkey', ini.pub, '--confirm-human', '--out', hsPath]);
  assert.equal(accepted.status, 0, accepted.stderr);

  const verified = run('receipt-verify.js', [hsPath, '--no-dns']);
  assert.equal(verified.status, 0, verified.stdout + verified.stderr);
});
