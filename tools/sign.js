#!/usr/bin/env node
// B2B-HM/0.1 — firma un manifiesto: fija public_key, encadena previous_hash,
// calcula manifest_hash (SHA-256 canónico) y firma Ed25519 sobre ese hash.
// Falla cerrado: no firma borradores con placeholders de contenido (fuera de trust,
// cuyos valores pre-firma son reemplazados aquí) ni manifiestos que no validan.
// Flujo draft → published (SPEC §2.1): un manifiesto status "draft" solo se promueve
// y firma con --approve explícito; --dry-run muestra el pre-vuelo sin escribir nada.
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import {
  applySignature,
  buildDnsTxtValue,
  findPlaceholders,
  formatPreflightSummary,
  summarizePreflight,
  validateManifest,
} from './lib/core.js';

function usage() {
  console.error(`Uso: node tools/sign.js <manifiesto.json> --key <privada.pem> [opciones]
       node tools/sign.js <manifiesto.json> --dry-run [--previous <prev.json>]

  --key           llave privada Ed25519 (la generada por keygen.js); obligatoria para firmar
  --dry-run       pre-vuelo: muestra identidad, SLA, canal, impacto de lock 30d/cooldown 180d,
                  needs y standards contra --previous (si se entrega). No firma ni escribe nada
                  y no requiere --key. Exit 0 = pre-vuelo mostrado (revisa los bloqueos en la salida).
  --approve       promoción explícita draft → published: obligatoria si la entrada tiene
                  status "draft" (sin --approve se muestra el pre-vuelo y no se firma nada).
  --previous      manifiesto anterior firmado (encadena previous_hash y exige el lock de 30d)
  --previous-hash sha256:<hex> directo, en vez de --previous
  --out           archivo de salida (default: sobrescribe la entrada si ya era "published";
                  si se promueve un "draft", escribe el hermano b2b-handshake.json y deja
                  intacta la fuente draft)
  --history-dir   guarda snapshot <hash>.json y actualiza el b2b-changelog.json hermano
  --at            instante ISO de firma (default: ahora); fija published_at y valida
                  contra ese instante — úsalo solo para tests determinísticos.
                  published_at/expires_at (+90d) se refrescan siempre al firmar.`);
}

const args = process.argv.slice(2);
let input = null;
const opts = {
  key: null, previous: null, previousHash: null, out: null, historyDir: null, at: null,
  dryRun: false, approve: false,
};
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  const next = () => {
    if (!args[i + 1]) { console.error(`${a} requiere un valor`); process.exit(2); }
    return args[++i];
  };
  if (a === '--help' || a === '-h') { usage(); process.exit(0); }
  else if (a === '--key') opts.key = next();
  else if (a === '--previous') opts.previous = next();
  else if (a === '--previous-hash') opts.previousHash = next();
  else if (a === '--out') opts.out = next();
  else if (a === '--history-dir') opts.historyDir = next();
  else if (a === '--at') opts.at = next();
  else if (a === '--dry-run') opts.dryRun = true;
  else if (a === '--approve') opts.approve = true;
  else if (a.startsWith('--')) { console.error(`flag desconocido: ${a}`); usage(); process.exit(2); }
  else if (!input) input = a;
  else { console.error(`argumento inesperado: ${a}`); usage(); process.exit(2); }
}
if (!input) { usage(); process.exit(2); }

function readJson(path, label) {
  try {
    return JSON.parse(readFileSync(path, 'utf8'));
  } catch (e) {
    console.error(`${label}: no se pudo leer/parsear ${path} (${e.message})`);
    process.exit(2);
  }
}

const manifest = readJson(input, 'manifiesto');
const originalStatus = manifest.status;

let previousManifest = null;
let previousHash = opts.previousHash;
if (opts.previous) {
  previousManifest = readJson(opts.previous, 'manifiesto previo');
  const prev = previousManifest?.trust?.manifest_hash;
  if (typeof prev !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(prev)) {
    console.error('--previous: el manifiesto previo no tiene un trust.manifest_hash válido');
    process.exit(1);
  }
  if (previousHash && previousHash !== prev) {
    console.error('--previous-hash no coincide con el manifest_hash de --previous');
    process.exit(1);
  }
  previousHash = prev;
}

const printPreflight = () => {
  console.log(formatPreflightSummary(summarizePreflight(manifest, previousManifest)));
};

// H-08 (v0.1.3): la PII sospechada se avisa también en el pre-vuelo, sin
// reproducir el dato detectado (warning no bloqueante de validateManifest).
const printPiiWarnings = (m) => {
  const r = validateManifest(m, { draft: m?.status === 'draft' });
  for (const w of r.warnings.filter((x) => x.code === 'PII_SUSPECTED')) {
    console.error(`  ⚠ [${w.code}] ${w.message}`);
  }
};

// Pre-vuelo: revisión sin firmar ni escribir (no requiere llave).
if (opts.dryRun) {
  printPreflight();
  printPiiWarnings(manifest);
  console.log('dry-run: no se firmó ni escribió ningún archivo.');
  process.exit(0);
}

// Promoción explícita: un draft jamás se firma por accidente.
if (originalStatus === 'draft' && !opts.approve) {
  printPreflight();
  console.error('\nsign: el manifiesto está en draft; para promoverlo a published debes confirmarlo explícitamente con --approve (no se firmó nada).');
  process.exit(1);
}
if (originalStatus !== 'draft' && originalStatus !== 'published') {
  printPreflight();
  console.error(`\nsign: status debe ser "draft" o "published", recibido: ${JSON.stringify(originalStatus ?? null)} (no se firmó nada).`);
  process.exit(1);
}
if (!opts.key) { usage(); process.exit(2); }

// Placeholders de contenido (needs, identity, capabilities…) bloquean la firma:
// son datos que el emisor debe confirmar. Los de trust.* son valores pre-firma
// que applySignature sobrescribe (public_key, manifest_hash, signature).
const placeholders = findPlaceholders(manifest).filter((p) => !p.path.startsWith('$.trust.'));
if (placeholders.length > 0) {
  console.error('manifiesto borrador: contiene placeholders de contenido sin confirmar; complétalos antes de firmar:');
  for (const p of placeholders) console.error(`  - ${p.path}: "${p.value}"`);
  process.exit(1);
}

// Historial previo (para cooldown) y changelog: se leen antes de escribir nada.
let history = [];
let changelog = [];
let changelogPath = null;
if (opts.historyDir) {
  changelogPath = join(dirname(opts.historyDir), 'b2b-changelog.json');
  try {
    const files = readdirSync(opts.historyDir).filter((f) => f.endsWith('.json') && f !== 'b2b-changelog.json');
    for (const f of files) {
      try { history.push(JSON.parse(readFileSync(join(opts.historyDir, f), 'utf8'))); } catch { /* snapshot ilegible: se ignora en cooldown */ }
    }
  } catch { /* el directorio aún no existe: historial vacío */ }
  try {
    changelog = JSON.parse(readFileSync(changelogPath, 'utf8'));
    if (!Array.isArray(changelog)) throw new Error('no es un arreglo');
  } catch (e) {
    if (e.code !== 'ENOENT') {
      console.error(`${changelogPath}: changelog existente ilegible (${e.message}); no se sobrescribe`);
      process.exit(1);
    }
    changelog = [];
  }
}

// Instante de firma: por defecto ahora (UTC); --at solo para tests determinísticos.
// published_at/expires_at (+90d exactos) se fijan siempre aquí, antes de hashear.
// applySignature deja el resultado en status "published" (promoción del draft).
const atMs = opts.at ? Date.parse(opts.at) : Date.now();
if (Number.isNaN(atMs)) {
  console.error(`--at: instante inválido: ${JSON.stringify(opts.at)}`);
  process.exit(2);
}
manifest.published_at = new Date(atMs).toISOString();
manifest.expires_at = new Date(atMs + 90 * 86_400_000).toISOString();

let signed;
try {
  const privatePem = readFileSync(opts.key, 'utf8');
  signed = applySignature(manifest, {
    privateKeyPem: privatePem,
    ...(previousHash !== null ? { previousHash } : {}),
  });
} catch (e) {
  console.error(`no se pudo firmar con la llave ${opts.key} (${e.message})`);
  process.exit(1);
}

const result = validateManifest(signed, {
  at: atMs,
  ...(previousManifest ? { previous: previousManifest } : {}),
  history,
});
if (!result.valid) {
  console.error('el manifiesto firmado no supera la validación de reglas duras; no se escribe nada:');
  for (const e of result.errors) console.error(`  - [${e.code}] ${e.message}`);
  process.exit(1);
}
// Warnings no bloqueantes (p. ej. PII_SUSPECTED, H-08): se muestran, no se callan.
for (const w of result.warnings) console.error(`  ⚠ [${w.code}] ${w.message}`);

// Al promover un draft sin --out explícito, la publicación va al hermano
// b2b-handshake.json y la fuente draft queda intacta para seguir iterando.
const promotedFromDraft = originalStatus === 'draft';
const outPath = opts.out ?? (promotedFromDraft ? join(dirname(input), 'b2b-handshake.json') : input);
const content = `${JSON.stringify(signed, null, 2)}\n`;
mkdirSync(dirname(outPath) || '.', { recursive: true });
writeFileSync(outPath, content);

const hashHex = signed.trust.manifest_hash.slice('sha256:'.length);
if (opts.historyDir) {
  mkdirSync(opts.historyDir, { recursive: true });
  writeFileSync(join(opts.historyDir, `${hashHex}.json`), content);
  const previousIds = previousManifest ? previousManifest.capabilities.map((c) => c.id) : [];
  const currentIds = signed.capabilities.map((c) => c.id);
  const entry = {
    manifest_hash: signed.trust.manifest_hash,
    previous_hash: signed.trust.previous_hash,
    published_at: signed.published_at,
    capabilities: currentIds,
    events: [
      ...currentIds
        .filter((id) => !previousIds.includes(id))
        .map((id) => ({ type: 'capability_added', capability_id: id, at: signed.published_at })),
      ...previousIds
        .filter((id) => !currentIds.includes(id))
        .map((id) => ({ type: 'capability_removed', capability_id: id, removed_at: signed.published_at })),
    ],
  };
  changelog = [...changelog.filter((c) => c.manifest_hash !== entry.manifest_hash), entry]
    .sort((a, b) => String(a.published_at).localeCompare(String(b.published_at)));
  writeFileSync(changelogPath, `${JSON.stringify(changelog, null, 2)}\n`);
}

console.log(`manifest_hash: ${signed.trust.manifest_hash}`);
console.log(`key_id (kid): ${signed.trust.key_id}`);
console.log(`TXT DNS: _b2b-hm.${signed.identity.domain} → ${buildDnsTxtValue(signed.trust.public_key.slice('ed25519:'.length), signed.trust.key_id)}`);
console.log(`firmado: ${outPath}`);
if (promotedFromDraft) {
  console.log(outPath === input
    ? `promoción draft → published sobre la misma ruta: ${input}`
    : `promoción draft → published: ${input} → ${outPath} (fuente draft intacta)`);
}
if (opts.historyDir) console.log(`snapshot: ${join(opts.historyDir, `${hashHex}.json`)}`);
