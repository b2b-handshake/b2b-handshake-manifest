// B2B-HM/0.1 — núcleo compartido (canonización, hash, firma y validación).
// Cero dependencias: solo node:crypto. Ver SPEC.md §3–§5 para las definiciones normativas.
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  randomUUID,
  sign as cryptoSign,
  verify as cryptoVerify,
} from 'node:crypto';

export const PROTOCOL = 'B2B-HM/0.1';
export const PROTOCOL_V02 = 'B2B-HM/0.2';
export const REQUEST_PROTOCOL = 'B2B-HM-REQUEST/0.2';
export const RECEIPT_PROTOCOL = 'B2B-HM-RECEIPT/0.2';
export const SUPPORTED_MANIFEST_PROTOCOLS = ['B2B-HM/0.1', 'B2B-HM/0.2'];
export const SIGN_RECEIPT_PREFIX = 'b2b-hm-receipt-v0.2:';
export const RECEIPT_CATEGORIES = ['proposal-answered', 'technical-diagnosis', 'service-delivery', 'partnership'];
export const MAX_RECEIPT_BYTES = 8192;
export const MAX_SUMMARY_RECEIPT_CHARS = 240;
export const MAX_HTML_BYTES = 262144;
export const DNS_TXT_VERSION = 'b2b-hm0.1';
export const MAX_CAPABILITIES = 5;
export const MAX_NEEDS = 6;
export const MAX_PROOFS_PER_CAPABILITY = 5;
export const CAPABILITY_LOCK_DAYS = 30;
export const RELISTING_COOLDOWN_DAYS = 180;
export const MANIFEST_TTL_DAYS = 90;
export const MAX_RESPONSE_SLA_HOURS = 72;
export const SIGN_DOMAIN_PREFIX = 'b2b-hm-v0.1:';
export const NEED_STATUSES = ['open', 'exploratory', 'paused', 'closed'];
export const MANIFEST_STATUSES = ['draft', 'published'];
export const MAX_STANDARDS_ENTRIES = 10;
export const STANDARD_CATEGORIES = ['accessibility', 'security', 'privacy', 'inclusion', 'sustainability', 'open_source'];
export const STANDARD_VERIFICATIONS = ['automated_web', 'public_record'];
// Hardening v0.1.1 (SPEC §5.7): tolerancia de reloj para rechazar published_at
// en el futuro sin castigar desfases menores de reloj.
// Hardening v0.1.2 (ART-20261211-b2b-hm-v012-hardening-jcs-antispam-spec-v1):
// tope duro único de 16 KB y topes «safeText» por campo en sincronía con el
// JSON Schema público (b2b-handshake.github.io, §1.4: sin divergencias silenciosas).
export const MAX_MANIFEST_BYTES = 16384;
export const MAX_NAME_CHARS = 120;
export const MAX_LEGAL_NAME_CHARS = 160;
export const MAX_SUMMARY_CHARS = 280;
export const MAX_LOCATION_CHARS = 120;
export const MAX_TIMEZONE_CHARS = 64;
export const MAX_TITLE_CHARS = 120;
export const MAX_DESCRIPTION_CHARS = 240;
export const MAX_CRITERIA_CHARS = 240;
export const MAX_SCOPE_CHARS = 240;
export const MAX_BUSINESS_HOURS_CHARS = 120;
export const MAX_PACT_CHARS = 280;
export const MAX_PROOF_TYPE_CHARS = 48;
export const MAX_URL_CHARS = 512;
export const MAX_STANDARD_CODE_CHARS = 64;
export const MAX_CONTACT_PATH_CHARS = 128;
export const MAX_IDENTITY_LIST_ITEMS = 10;
export const MAX_LANGUAGE_CHARS = 16;
export const MAX_SERVICE_SCOPE_CHARS = 64;
export const MAX_SLUG_CHARS = 64;
export const CADENCE_MAX = { max_follow_ups: 10, follow_up_delay_days: 90, rejection_cooldown_days: 365 };
export const PUBLISHED_FUTURE_TOLERANCE_MS = 5 * 60 * 1000;

const DAY_MS = 86_400_000;
export const SLUG_RE = /^[a-z0-9]+(-[a-z0-9]+)*$/;
const STANDARD_CODE_RE = /^[a-z0-9]+([-.][a-z0-9]+)*$/;
const HOSTNAME_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/i;
const SHA256_RE = /^sha256:[0-9a-f]{64}$/;
const ED25519_RE = /^ed25519:[A-Za-z0-9_-]+$/;
const PLACEHOLDER_RE = /\[CONFIRMAR|\[GENERADO|\[GENERAR|GENERADO_POR_PICKLE/;
const YMD_RE = /^(\d{4})-(\d{2})-(\d{2})$/;

const isPlainObject = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);
const clone = (v) => structuredClone(v);
const nonEmptyString = (v) => typeof v === 'string' && v.trim().length > 0;

/**
 * Serialización de strings según RFC 8785 (JCS) §3.2.2: escapes mínimos
 * (`"`, `\`, `\b`, `\f`, `\n`, `\r`, `\t` y `\u00xx` para el resto de C0),
 * resto de caracteres sin escapar (UTF-8 al hashear). Un surrogate solitario
 * no tiene representación UTF-8 determinista entre implementaciones: se rechaza.
 */
function serializeJcsString(s) {
  let out = '"';
  for (const ch of s) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xd800 && cp <= 0xdfff) throw new TypeError('canonical(JCS): surrogate solitario no representable en UTF-8');
    if (ch === '"') out += '\\"';
    else if (ch === '\\') out += '\\\\';
    else if (ch === '\b') out += '\\b';
    else if (ch === '\f') out += '\\f';
    else if (ch === '\n') out += '\\n';
    else if (ch === '\r') out += '\\r';
    else if (ch === '\t') out += '\\t';
    else if (cp < 0x20) out += `\\u${cp.toString(16).padStart(4, '0')}`;
    else out += ch;
  }
  return `${out}"`;
}

/**
 * Canonización RFC 8785 (JCS) estricta (SPEC §3.1, v0.1.2 S2): claves ordenadas
 * por unidades UTF-16 (el `.sort()` por defecto de JS), sin espacios, números
 * como ECMAScript Number::toString (el schema solo admite enteros puros, donde
 * esto coincide byte a byte con JCS) y strings con escapes mínimos. Cero
 * dependencias; la equivalencia con implementaciones JCS de terceros se fija
 * con `test-vectors.json` de la raíz del paquete.
 */
export function canonicalStringify(value) {
  if (value === null) return 'null';
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('canonical: número no finito');
    return JSON.stringify(value);
  }
  if (typeof value === 'string') return serializeJcsString(value);
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (Array.isArray(value)) return `[${value.map(canonicalStringify).join(',')}]`;
  if (isPlainObject(value)) {
    const parts = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort()
      .map((k) => `${serializeJcsString(k)}:${canonicalStringify(value[k])}`);
    return `{${parts.join(',')}}`;
  }
  throw new TypeError(`canonical: tipo no soportado ${typeof value}`);
}

/** kid (v0.1.2 S3): primeros 16 hex del SHA-256 de los bytes de la llave pública (SPKI DER en base64url). */
export function kidFromPublicKeyB64Url(b64url) {
  return createHash('sha256').update(Buffer.from(b64url, 'base64url')).digest('hex').slice(0, 16);
}

/** Huella completa de una llave pública: `sha256:<hex>` del SPKI DER (el kid es su prefijo de 16 hex). */
export function keyFingerprintFromPublicKeyB64Url(b64url) {
  return `sha256:${createHash('sha256').update(Buffer.from(b64url, 'base64url')).digest('hex')}`;
}

export function keyFingerprintFromPrivatePem(privateKeyPem) {
  return keyFingerprintFromPublicKeyB64Url(publicKeyB64UrlFromPrivatePem(privateKeyPem));
}

export function kidFromPublicKeyString(publicKey) {
  if (typeof publicKey !== 'string') return null;
  const b64 = publicKey.startsWith('ed25519:') ? publicKey.slice('ed25519:'.length) : publicKey;
  if (!/^[A-Za-z0-9_-]+$/.test(b64)) return null;
  return kidFromPublicKeyB64Url(b64);
}

const KID_RE = /^[0-9a-f]{16}$/;

/**
 * Anti prompt-injection por Unicode invisible (v0.1.2 S1, endurecido en
 * v0.1.3/H-03): validación estricta por categoría Unicode — se rechaza todo
 * carácter de categoría Cc, Cf, Zl, Zp, Cs (incluye surrogates solitarios) o
 * Co (uso privado), permitiendo solo `\n` (U+000A) y `\t` (U+0009) donde el
 * texto libre los admite (los campos con formato propio —rutas, slugs, URLs—
 * se protegen además con sus validadores específicos). La lista por
 * categorías reemplaza la lista negra parcial v0.1.2, que dejaba pasar
 * invisibles como U+061C, U+00AD, U+2028/U+2029 o los Unicode Tags. Fuera de
 * esas categorías se bloquean explícitamente los invisibles que ninguna
 * categoría marca: U+034F (combining grapheme joiner, Mn), los fillers Hangul
 * U+115F/U+1160/U+3164/U+FFA0 (Lo invisibles) y los Variation Selectors
 * suplementarios U+E0100–U+E01EF (vector ASCII smuggling, Mn).
 */
const FORBIDDEN_CHARS_RE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}\p{Co}\u034F\u115F\u1160\u3164\uFFA0\u{E0100}-\u{E01EF}]/u;

export function hasForbiddenControlChars(s) {
  if (typeof s !== 'string') return false;
  for (const ch of s) {
    if (ch === '\n' || ch === '\t') continue;
    if (FORBIDDEN_CHARS_RE.test(ch)) return true;
  }
  return false;
}

/**
 * PII sospechada en texto libre (v0.1.3/H-08): el manifiesto es un documento
 * público y firmado; un correo, un teléfono internacional (+56) o un RUT
 * chileno (XX.XXX.XXX-K) en sus campos son datos personales publicados por
 * error (SPEC §9). Solo genera warning no bloqueante (`PII_SUSPECTED`) y el
 * aviso jamás reproduce el texto detectado, para no redistribuirlo en logs.
 * Recorre los strings fuera de `trust` (salvo `trust.peer_attestations[]`),
 * igual que el escaneo de caracteres prohibidos.
 */
const PII_PATTERNS = [
  { kind: 'una dirección de correo electrónico', re: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/ },
  { kind: 'un número de teléfono internacional (+56)', re: /\+56[\s-]?9[\s-]?\d{4}[\s-]?\d{4}\b/ },
  { kind: 'un RUT chileno', re: /\b\d{1,2}\.\d{3}\.\d{3}-[\dkK]\b/ },
];

export function findSuspectedPii(value, path = '$', out = []) {
  if (typeof value === 'string') {
    for (const { kind, re } of PII_PATTERNS) {
      if (re.test(value)) out.push({ path, kind });
    }
  } else if (Array.isArray(value)) {
    value.forEach((item, i) => findSuspectedPii(item, `${path}[${i}]`, out));
  } else if (isPlainObject(value)) {
    for (const [k, v] of Object.entries(value)) {
      if (path === '$' && k === 'trust') {
        if (isPlainObject(v) && v.peer_attestations !== undefined) {
          findSuspectedPii(v.peer_attestations, '$.trust.peer_attestations', out);
        }
        continue;
      }
      findSuspectedPii(v, `${path}.${k}`, out);
    }
  }
  return out;
}

/**
 * Recorre todos los strings del manifiesto buscando S1: el subárbol `trust`
 * es formato ASCII estricto (llaves/hash/firma validadas por regex), EXCEPTO
 * `trust.peer_attestations[]`, cuyo texto declara un tercero y sí puede
 * traer invisibles firmados (fix de revisión v0.1.2).
 */
export function findForbiddenControlChars(value, path = '$', out = []) {
  if (typeof value === 'string') {
    if (hasForbiddenControlChars(value)) out.push({ path, value });
  } else if (Array.isArray(value)) {
    value.forEach((item, i) => findForbiddenControlChars(item, `${path}[${i}]`, out));
  } else if (isPlainObject(value)) {
    for (const [k, v] of Object.entries(value)) {
      if (path === '$' && k === 'trust') {
        if (isPlainObject(v) && v.peer_attestations !== undefined) {
          findForbiddenControlChars(v.peer_attestations, '$.trust.peer_attestations', out);
        }
        continue;
      }
      findForbiddenControlChars(v, `${path}.${k}`, out);
    }
  }
  return out;
}

/**
 * Zona IANA válida (v0.1.2 §1.3): patrón público `Area/Ciudad` + nombre
 * canónico resuelto por `Intl` (sin dependencias). Se acepta cualquier caja
 * (`america/santiago`) pero no alias (`US/Eastern` resuelve a
 * `America/New_York`): el manifiesto debe declarar el nombre canónico, que es
 * el único que todos los consumidores interpretan igual.
 */
export function isValidIanaTimeZone(tz) {
  if (typeof tz !== 'string' || tz.length > MAX_TIMEZONE_CHARS) return false;
  if (!/^[A-Za-z_]+(?:\/[A-Za-z0-9_+.-]+)+$/.test(tz)) return false;
  try {
    const resolved = Intl.DateTimeFormat('en-US', { timeZone: tz }).resolvedOptions().timeZone;
    return resolved.toLowerCase() === tz.toLowerCase();
  } catch {
    return false;
  }
}

/** ISO-8601 UTC estricto con `Z` y componentes reales (v0.1.2 S5, `proofs[].captured_at`). */
export function isValidUtcDateTime(s) {
  if (typeof s !== 'string') return false;
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d+)?Z$/.exec(s);
  if (!m) return false;
  const ms = Date.parse(s);
  if (Number.isNaN(ms)) return false;
  const d = new Date(ms);
  return d.getUTCFullYear() === Number(m[1]) && d.getUTCMonth() === Number(m[2]) - 1 && d.getUTCDate() === Number(m[3])
    && d.getUTCHours() === Number(m[4]) && d.getUTCMinutes() === Number(m[5]) && d.getUTCSeconds() === Number(m[6]);
}

/**
 * manifest_hash = sha256:hex(canonical(manifiesto con trust.manifest_hash=null y trust.signature=null)).
 * El resto de trust (public_key, previous_hash) sí forma parte del contenido firmado.
 */
export function computeManifestHash(manifest) {
  const payload = clone(manifest);
  payload.trust = { ...(isPlainObject(payload.trust) ? payload.trust : {}), manifest_hash: null, signature: null };
  return createHash('sha256').update(canonicalStringify(payload), 'utf8').digest('hex');
}

export function publicKeyB64UrlFromPrivatePem(privateKeyPem) {
  const pub = createPublicKey(createPrivateKey(privateKeyPem));
  return pub.export({ format: 'der', type: 'spki' }).toString('base64url');
}

export function publicKeyB64UrlFromPublicPem(publicKeyPem) {
  return createPublicKey(publicKeyPem).export({ format: 'der', type: 'spki' }).toString('base64url');
}

export function parsePublicKeyB64Url(b64url) {
  const key = createPublicKey({ key: Buffer.from(b64url, 'base64url'), format: 'der', type: 'spki' });
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new TypeError(`llave pública SPKI no es Ed25519 (asymmetricKeyType: ${key.asymmetricKeyType ?? 'desconocido'})`);
  }
  return key;
}

/** Parsea un valor TXT DNS `v=b2b-hm0.1; k=ed25519; p=<b64url>` a campos (SPEC §3.4). */
export function parseDnsTxtValue(txt) {
  if (typeof txt !== 'string') return null;
  const fields = {};
  for (const seg of txt.split(';')) {
    const [k, ...rest] = seg.split('=');
    if (k && rest.length) fields[k.trim()] = rest.join('=').trim();
  }
  return fields;
}

/** Normaliza un host para comparar orígenes: minúsculas y sin punto final (raíz DNS). */
export function normalizeHost(host) {
  if (typeof host !== 'string') return null;
  const h = host.trim().toLowerCase().replace(/\.$/, '');
  return h.length > 0 ? h : null;
}

/** Ruta de contacto válida: parte con `/`, no es protocol-relative (`//`) y sin whitespace/control/backslash. */
export function isValidContactPath(p) {
  return typeof p === 'string'
    && p.length <= MAX_CONTACT_PATH_CHARS
    && p.startsWith('/')
    && !p.startsWith('//')
    && !/[\s\\\u0000-\u001f\u007f]/.test(p);
}

/** Firma Ed25519 sobre "<dominio>:<hex ASCII>" del manifest_hash (SPEC §3.3). */
export function signManifestHashHex(hashHex, privateKeyPem) {
  const payload = Buffer.from(`${SIGN_DOMAIN_PREFIX}${hashHex}`, 'utf8');
  return cryptoSign(null, payload, createPrivateKey(privateKeyPem)).toString('base64url');
}

export function verifyManifestHashHex(hashHex, publicKeyB64Url, signatureB64Url) {
  try {
    return cryptoVerify(
      null,
      Buffer.from(`${SIGN_DOMAIN_PREFIX}${hashHex}`, 'utf8'),
      parsePublicKeyB64Url(publicKeyB64Url),
      Buffer.from(signatureB64Url, 'base64url'),
    );
  } catch {
    return false;
  }
}

/**
 * Devuelve un manifiesto nuevo con public_key, manifest_hash y signature ya aplicados.
 * Firmar es publicar: el resultado siempre queda con status "published" (SPEC §2.1),
 * así un draft promovido por sign --approve entra sellado como published.
 */
export function applySignature(manifest, { privateKeyPem, previousHash } = {}) {
  if (!isPlainObject(manifest)) throw new TypeError('applySignature: el manifiesto debe ser un objeto');
  const next = clone(manifest);
  next.status = 'published';
  next.trust = isPlainObject(next.trust) ? next.trust : {};
  if (previousHash !== undefined) next.trust.previous_hash = previousHash;
  const pubB64 = publicKeyB64UrlFromPrivatePem(privateKeyPem);
  next.trust.public_key = `ed25519:${pubB64}`;
  next.trust.key_id = kidFromPublicKeyB64Url(pubB64);
  next.trust.manifest_hash = null;
  next.trust.signature = null;
  const hashHex = computeManifestHash(next);
  next.trust.manifest_hash = `sha256:${hashHex}`;
  next.trust.signature = `ed25519:${signManifestHashHex(hashHex, privateKeyPem)}`;
  return next;
}

export function buildDnsTxtValue(publicKeyB64Url, kid = kidFromPublicKeyB64Url(publicKeyB64Url), manifestUrl = null) {
  const base = `v=${DNS_TXT_VERSION}; k=ed25519; kid=${kid}; p=${publicKeyB64Url}`;
  // Nivel 2 (v0.2): manifest alojado externamente, anclado por DNS vía manifest_url.
  return manifestUrl ? `${base}; manifest_url=${manifestUrl}` : base;
}

/** Busca placeholders de borrador sin confirmar en cualquier string del manifiesto. */
export function findPlaceholders(value, path = '$', out = []) {
  if (typeof value === 'string') {
    if (PLACEHOLDER_RE.test(value)) out.push({ path, value });
  } else if (Array.isArray(value)) {
    value.forEach((item, i) => findPlaceholders(item, `${path}[${i}]`, out));
  } else if (isPlainObject(value)) {
    for (const [k, v] of Object.entries(value)) findPlaceholders(v, `${path}.${k}`, out);
  }
  return out;
}

/**
 * Proofs que apuntan a la raíz del propio dominio (`https://<dominio>/`): evidencia
 * genérica, no específica de la capacidad. En draft es solo un warning de pre-vuelo.
 */
export function findGenericRootProofs(manifest) {
  const out = [];
  const domain = typeof manifest?.identity?.domain === 'string' ? manifest.identity.domain.toLowerCase() : null;
  if (!domain || !Array.isArray(manifest.capabilities)) return out;
  manifest.capabilities.forEach((cap) => {
    if (!isPlainObject(cap) || !Array.isArray(cap.proofs)) return;
    for (const proof of cap.proofs) {
      let url = null;
      try { url = new URL(proof?.url); } catch { url = null; }
      if (url && url.hostname.toLowerCase() === domain && (url.pathname === '/' || url.pathname === '')) {
        out.push({ capability_id: cap.id ?? null, url: proof.url });
      }
    }
  });
  return out;
}

/**
 * Resumen estructurado de pre-vuelo (sign --dry-run / aborto sin --approve):
 * identidad, SLA, canal, impacto de lock 30d / cooldown 180d contra la versión
 * previa (si se entregó), needs, standards y bloqueos pendientes (placeholders).
 */
export function summarizePreflight(manifest, previous = null) {
  const m = isPlainObject(manifest) ? manifest : {};
  const prev = isPlainObject(previous) ? previous : null;
  const placeholders = findPlaceholders(m).filter((p) => !p.path.startsWith('$.trust.'));
  const blockers = placeholders.map((p) => ({
    code: 'DRAFT_PLACEHOLDER',
    message: `placeholder sin confirmar en ${p.path}: "${p.value}" (resolver antes de --approve)`,
  }));
  if (!MANIFEST_STATUSES.includes(m.status)) {
    blockers.push({
      code: 'STATUS_INVALID',
      message: `status debe ser "draft" o "published", recibido: ${JSON.stringify(m.status ?? null)}`,
    });
  }
  const capabilityIds = Array.isArray(m.capabilities)
    ? m.capabilities.filter(isPlainObject).map((c) => c.id).filter((id) => typeof id === 'string')
    : [];
  const previousIds = prev && Array.isArray(prev.capabilities)
    ? prev.capabilities.filter(isPlainObject).map((c) => c.id).filter((id) => typeof id === 'string')
    : [];
  const standards = Array.isArray(m.standards) ? m.standards : null;
  return {
    status: m.status ?? null,
    identity: {
      name: m.identity?.name ?? null,
      legal_name: m.identity?.legal_name ?? null,
      domain: m.identity?.domain ?? null,
      timezone: m.identity?.timezone ?? null,
      sameAs: Array.isArray(m.identity?.same_as) ? m.identity.same_as.filter((u) => typeof u === 'string') : [],
    },
    keyId: m.trust?.key_id ?? null,
    slaHours: m.contact_policy?.response_sla_hours ?? null,
    contactChannel: {
      path: m.contact_channel?.path ?? null,
      closePath: m.contact_channel?.close_path ?? null,
    },
    capabilities: capabilityIds,
    added: prev ? capabilityIds.filter((id) => !previousIds.includes(id)) : [...capabilityIds],
    removed: prev ? previousIds.filter((id) => !capabilityIds.includes(id)) : [],
    hasPrevious: prev !== null,
    needs: Array.isArray(m.needs)
      ? m.needs.filter(isPlainObject).map((n) => ({ id: n.id ?? null, status: n.status ?? null, title: n.title ?? null }))
      : [],
    standards: {
      count: standards ? standards.length : 0,
      codes: standards ? standards.filter(isPlainObject).map((s) => s.code).filter((c) => typeof c === 'string') : [],
      empty: !standards || standards.length === 0,
    },
    genericRootProofs: findGenericRootProofs(m),
    blockers,
  };
}

/** Texto legible del resumen de pre-vuelo para CLI (sign --dry-run / sin --approve). */
export function formatPreflightSummary(summary) {
  const s = summary;
  const line = (label, value) => `  ${label}: ${value}`;
  const lines = [
    `Pre-vuelo B2B-HM — status: ${JSON.stringify(s.status)} (revisión, sin firmar ni publicar)`,
    line('Identidad', `${s.identity.name ?? '?'} (${s.identity.legal_name ?? '?'}) — ${s.identity.domain ?? '?'}`),
    ...(s.identity.sameAs.length > 0 ? [line(`Presencia verificable (${s.identity.sameAs.length})`, s.identity.sameAs.join(', '))] : []),
    line('SLA de respuesta', s.slaHours === null ? '?' : `${s.slaHours}h hábiles`),
    line('Canal de contacto', `${s.contactChannel.path ?? '?'}${s.contactChannel.closePath ? ` (cierre: ${s.contactChannel.closePath})` : ''}`),
    line(`Capacidades (${s.capabilities.length})`, s.capabilities.join(', ') || '(ninguna)'),
    line(
      'Entran al lock de 30d (nuevas)',
      s.hasPrevious
        ? (s.added.join(', ') || '(ninguna nueva vs. versión previa)')
        : `${s.added.join(', ') || '(ninguna)'} (primera publicación: todas entran al lock)`,
    ),
    line(
      'Entran al cooldown de 180d (retiradas)',
      s.hasPrevious ? (s.removed.join(', ') || '(ninguna retirada vs. versión previa)') : '(sin versión previa contra qué comparar)',
    ),
    line(
      `Needs (${s.needs.length})`,
      s.needs.map((n) => `${n.id}=${n.status}`).join(', ') || '(sin needs declaradas)',
    ),
    line(
      'Standards',
      s.standards.empty
        ? '⚠ vacío/ausente — recomendado declarar al menos un estándar verificable (SPEC §5.6)'
        : `${s.standards.count}: ${s.standards.codes.join(', ')}`,
    ),
  ];
  if (s.genericRootProofs.length > 0) {
    lines.push(line(
      'Proofs genéricos a la raíz',
      s.genericRootProofs.map((p) => `${p.capability_id ?? '?'} → ${p.url}`).join('; '),
    ));
  }
  lines.push(line(
    'Bloqueos pendientes',
    s.blockers.length > 0
      ? `\n${s.blockers.map((b) => `    - [${b.code}] ${b.message}`).join('\n')}`
      : 'ninguno',
  ));
  return lines.join('\n');
}

export function isValidYmd(s) {
  if (typeof s !== 'string') return false;
  const m = YMD_RE.exec(s);
  if (!m) return false;
  const ms = ymdToMs(s);
  const d = new Date(ms);
  return d.getUTCFullYear() === Number(m[1]) && d.getUTCMonth() === Number(m[2]) - 1 && d.getUTCDate() === Number(m[3]);
}

export function ymdToMs(s) {
  const m = YMD_RE.exec(s);
  return m ? Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3])) : NaN;
}

/** Exige fecha+hora con zona explícita (Z o ±hh:mm/±hhmm): manifiestos ambiguos no se firman. */
export function parseDateTimeWithTz(s) {
  if (typeof s !== 'string') return NaN;
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})$/.test(s)) return NaN;
  return Date.parse(s);
}

function parseInstantFlexible(s) {
  if (isValidYmd(s)) return ymdToMs(s);
  return parseDateTimeWithTz(s);
}

const wholeDaysBetween = (fromMs, toMs) => Math.floor((toMs - fromMs) / DAY_MS);

/**
 * Valida un manifiesto contra las reglas duras de B2B-HM/0.1 (SPEC §5).
 * options: { at?, previous?, history?, dnsTxt?: string, dnsTxts?: string[], originHost?: string, draft?: boolean }
 * history: snapshots con removed_capabilities: [{ id, removed_at }] para el cooldown de 180d.
 * dnsTxts: registros TXT en transición/doble publicación durante rotación (SPEC §8):
 * basta que uno coincida con trust.public_key (tiene precedencia sobre dnsTxt).
 * originHost: hostname del origen desde donde se descargó el manifiesto; si se
 * entrega, debe coincidir exactamente con identity.domain (ORIGIN_MISMATCH).
 * draft: true valida un borrador de trabajo (SPEC §2.1): exige status "draft", omite
 * firma/hash/TTL/lock/cooldown/DNS y degrada placeholders, standards ausente y proofs
 * genéricos a warnings informativos no bloqueantes.
 */
export function validateManifest(manifest, options = {}) {
  const errors = [];
  const warnings = [];
  const err = (code, message) => errors.push({ code, message });
  const atMs = options.at === undefined
    ? Date.now()
    : options.at instanceof Date ? options.at.getTime() : typeof options.at === 'number' ? options.at : Date.parse(options.at);

  if (!isPlainObject(manifest)) {
    return { valid: false, errors: [{ code: 'NOT_OBJECT', message: 'el manifiesto debe ser un objeto JSON' }], warnings };
  }

  // H-04 (v0.1.3): un `at` no parseable es error de uso, jamás un bypass
  // silencioso de EXPIRED / PUBLISHED_IN_FUTURE (fail-closed). El CLI
  // validate.js aborta además con exit 2 antes de validar.
  if (options.at !== undefined && Number.isNaN(atMs)) {
    err('AT_INVALID', `options.at no es una fecha válida: ${JSON.stringify(options.at)} (se esperaba una fecha ISO-8601)`);
  }

  // Forma estricta (SPEC §5.7): additionalProperties:false en todos los niveles,
  // con el mismo allow-list que el JSON Schema. Un campo desconocido firmado es
  // superficie de prompt-injection/bloat para agentes que consumes el manifiesto.
  const checkUnknownFields = (obj, allowed, path) => {
    if (!isPlainObject(obj)) return;
    for (const k of Object.keys(obj)) {
      if (!allowed.includes(k)) err('UNKNOWN_FIELD', `${path}.${k} no está permitido (additionalProperties: false)`);
    }
  };
  const checkStringLength = (value, path, max) => {
    if (typeof value === 'string' && value.length > max) {
      err('STRING_TOO_LONG', `${path} supera el máximo de ${max} caracteres (recibidos: ${value.length})`);
    }
  };
  checkUnknownFields(manifest, ['protocol', 'status', 'version', 'published_at', 'expires_at', 'identity', 'capabilities', 'needs', 'standards', 'contact_channel', 'contact_policy', 'governance', 'trust', 'reputation'], '$');
  try {
    const bytes = Buffer.byteLength(JSON.stringify(manifest), 'utf8');
    if (bytes > MAX_MANIFEST_BYTES) {
      err('MANIFEST_TOO_LARGE', `el manifiesto serializado supera el máximo de ${MAX_MANIFEST_BYTES} bytes (recibidos: ${bytes})`);
    }
  } catch { /* valores no serializables: el resto de las reglas ya los reporta */ }

  // S1 (v0.1.2): caracteres de control/invisibles/BiDi/Unicode Tags en texto
  // libre son vectores de prompt-injection contra agentes que leen el manifiesto.
  for (const f of findForbiddenControlChars(manifest)) {
    err('FORBIDDEN_CONTROL_CHARS', `${f.path} contiene caracteres de control, invisibles, BiDi o Unicode Tags prohibidos (anti prompt-injection)`);
  }

  // H-08 (v0.1.3): PII sospechada en texto libre → warning no bloqueante. El
  // manifiesto es público y firmado (SPEC §9): avisar sin redistribuir el dato.
  for (const f of findSuspectedPii(manifest)) {
    warnings.push({ code: 'PII_SUSPECTED', message: `${f.path} podría contener ${f.kind}; es un documento público, elimínalo antes de publicar (SPEC §9)` });
  }

  const draft = options.draft === true;
  if (draft) {
    if (manifest.status !== 'draft') {
      err('DRAFT_EXPECTED', `validate --draft exige status "draft", recibido: ${JSON.stringify(manifest.status ?? null)} (para un manifiesto publicado valida sin --draft)`);
    }
    for (const p of findPlaceholders(manifest)) {
      warnings.push({ code: 'DRAFT_PLACEHOLDER', message: `placeholder en borrador ${p.path}: "${p.value}" (no bloquea en draft; debe resolverse antes de sign --approve)` });
    }
    if (!Array.isArray(manifest.standards) || manifest.standards.length === 0) {
      warnings.push({ code: 'STANDARDS_MISSING', message: 'standards ausente o vacío en el borrador (recomendado: declarar al menos un estándar verificable antes de publicar, SPEC §5.6)' });
    }
    for (const p of findGenericRootProofs(manifest)) {
      warnings.push({ code: 'ROOT_PROOF_GENERIC', message: `proof genérico a la raíz del dominio en capacidad "${p.capability_id}": ${p.url} (prefiere una URL específica por capacidad)` });
    }
  } else {
    if (manifest.status === 'draft') {
      err('DRAFT_NOT_PUBLISHED', `status debe ser "published" para validar como manifiesto público, recibido: "draft" (un borrador draft no se publica en /.well-known/; valídalo con --draft)`);
    } else if (manifest.status !== 'published') {
      err('STATUS_INVALID', `status debe ser "published" (manifiesto público) o "draft" (borrador; valídalo con --draft), recibido: ${JSON.stringify(manifest.status ?? null)} (sin status —legacy pre-status— o con un valor fuera de draft/published no es un manifiesto válido)`);
    }
    for (const p of findPlaceholders(manifest)) {
      err('DRAFT_PLACEHOLDER', `placeholder sin confirmar en ${p.path}: "${p.value}" (un borrador no es firmable ni publicable)`);
    }
  }

  // v0.2 retrocompatible: los manifiestos B2B-HM/0.1 existentes siguen siendo
  // válidos; B2B-HM/0.2 suma el bloque opcional `reputation` (SPEC §12).
  if (!SUPPORTED_MANIFEST_PROTOCOLS.includes(manifest.protocol)) err('UNSUPPORTED_PROTOCOL', `protocol debe ser "${PROTOCOL}" o "${PROTOCOL_V02}", recibido: ${JSON.stringify(manifest.protocol)}`);
  if (typeof manifest.version !== 'string' || !/^\d+\.\d+\.\d+$/.test(manifest.version)) {
    err('VERSION_INVALID', `version debe ser semver X.Y.Z, recibido: ${JSON.stringify(manifest.version)}`);
  }

  // v0.2: bloque opcional `reputation` (SPEC §12). Declara dónde vive la lista
  // pública de recibos co-firmados; declared_count es auto-reportado y NUNCA se
  // confía para métricas (eso lo audita `auditHandshakes` contra DNS).
  if (manifest.reputation !== undefined) {
    const rep = isPlainObject(manifest.reputation) ? manifest.reputation : null;
    if (!rep) {
      err('REPUTATION_INVALID', 'reputation debe ser un objeto { handshakes_url, declared_count, latest_receipt_hash }');
    } else {
      checkUnknownFields(rep, ['handshakes_url', 'declared_count', 'latest_receipt_hash'], 'reputation');
      let repUrl = null;
      try { repUrl = typeof rep.handshakes_url === 'string' && !/\s/.test(rep.handshakes_url) ? new URL(rep.handshakes_url) : null; } catch { repUrl = null; }
      if (!repUrl || repUrl.protocol !== 'https:') {
        err('REPUTATION_URL', 'reputation.handshakes_url debe ser una URL https:// válida');
      } else if (repUrl.username !== '' || repUrl.password !== '') {
        err('URL_CREDENTIALS', 'reputation.handshakes_url no debe contener credenciales embebidas');
      } else if (typeof manifest.identity?.domain === 'string' && normalizeHost(repUrl.hostname) !== normalizeHost(manifest.identity.domain)) {
        err('REPUTATION_URL_HOST', `reputation.handshakes_url debe estar en el propio dominio (identity.domain="${manifest.identity.domain}")`);
      }
      checkStringLength(rep.handshakes_url, 'reputation.handshakes_url', MAX_URL_CHARS);
      if (!Number.isInteger(rep.declared_count) || rep.declared_count < 0) {
        err('REPUTATION_COUNT', 'reputation.declared_count debe ser un entero >= 0');
      }
      if (!(rep.latest_receipt_hash === null || (typeof rep.latest_receipt_hash === 'string' && SHA256_RE.test(rep.latest_receipt_hash)))) {
        err('REPUTATION_HASH', 'reputation.latest_receipt_hash debe ser null o sha256:<64 hex>');
      }
    }
  }

  const identity = isPlainObject(manifest.identity) ? manifest.identity : {};
  checkUnknownFields(identity, ['name', 'legal_name', 'domain', 'summary', 'location', 'timezone', 'languages', 'service_scope', 'same_as'], 'identity');
  for (const field of ['name', 'legal_name', 'domain', 'summary', 'location']) {
    if (!nonEmptyString(identity[field])) err('IDENTITY_FIELD', `identity.${field} es obligatorio y no puede estar vacío`);
  }
  checkStringLength(identity.name, 'identity.name', MAX_NAME_CHARS);
  checkStringLength(identity.legal_name, 'identity.legal_name', MAX_LEGAL_NAME_CHARS);
  checkStringLength(identity.summary, 'identity.summary', MAX_SUMMARY_CHARS);
  checkStringLength(identity.location, 'identity.location', MAX_LOCATION_CHARS);
  // timezone es opcional en v0.1.2 (§1.3); si viene, debe ser una zona IANA válida
  // para que el SLA de 72h hábiles no nazca ambiguo según la geografía del lector.
  if (identity.timezone !== undefined) {
    checkStringLength(identity.timezone, 'identity.timezone', MAX_TIMEZONE_CHARS);
    if (!isValidIanaTimeZone(identity.timezone)) {
      err('IDENTITY_TIMEZONE', `identity.timezone debe ser una zona IANA válida (ej. "America/Santiago"), recibido: ${JSON.stringify(identity.timezone)}`);
    }
  }
  const domainOk = typeof identity.domain === 'string' && HOSTNAME_RE.test(identity.domain);
  if (typeof identity.domain === 'string' && identity.domain && !domainOk) {
    err('IDENTITY_DOMAIN', `identity.domain no es un hostname válido: "${identity.domain}"`);
  }
  for (const field of ['languages', 'service_scope']) {
    if (!Array.isArray(identity[field]) || identity[field].length === 0 || !identity[field].every(nonEmptyString)) {
      err('IDENTITY_FIELD', `identity.${field} debe ser un arreglo no vacío de strings`);
    } else {
      if (identity[field].length > MAX_IDENTITY_LIST_ITEMS) {
        err('IDENTITY_FIELD', `identity.${field} admite máximo ${MAX_IDENTITY_LIST_ITEMS} elementos (recibidos: ${identity[field].length})`);
      }
      const itemMax = field === 'languages' ? MAX_LANGUAGE_CHARS : MAX_SERVICE_SCOPE_CHARS;
      identity[field].forEach((item, idx) => {
        checkStringLength(item, `identity.${field}[${idx}]`, itemMax);
        if (field === 'languages' && typeof item === 'string' && item.length < 2) {
          err('IDENTITY_FIELD', `identity.languages[${idx}] debe tener al menos 2 caracteres (código de idioma)`);
        }
      });
    }
  }
  if (options.originHost !== undefined && options.originHost !== null && typeof identity.domain === 'string' && identity.domain) {
    const origin = normalizeHost(options.originHost);
    const declared = normalizeHost(identity.domain);
    if (origin !== declared) {
      err('ORIGIN_MISMATCH', `el origen declarado "${options.originHost}" no coincide con identity.domain="${identity.domain}" (manifiesto servido desde un host ajeno al emisor)`);
    }
  }
  if (identity.same_as !== undefined) {
    if (!Array.isArray(identity.same_as)) {
      err('IDENTITY_SAME_AS', 'identity.same_as debe ser un arreglo de URLs HTTPS');
    } else {
      if (identity.same_as.length > 10) {
        err('IDENTITY_SAME_AS_MAX', `identity.same_as admite máximo 10 URLs (recibidas: ${identity.same_as.length})`);
      }
      const seenSameAs = new Set();
      identity.same_as.forEach((rawUrl, idx) => {
        let parsed = null;
        try { parsed = typeof rawUrl === 'string' && !/\s/.test(rawUrl) ? new URL(rawUrl) : null; } catch { parsed = null; }
        if (!parsed || parsed.protocol !== 'https:') {
          err('IDENTITY_SAME_AS_URL', `identity.same_as[${idx}] debe ser una URL https:// válida`);
        } else if (parsed.username !== '' || parsed.password !== '') {
          // H-06 (v0.1.3): credenciales embebidas jamás en un documento público y firmado.
          err('URL_CREDENTIALS', `identity.same_as[${idx}] no debe contener credenciales embebidas (username/password en la URL)`);
        } else if (seenSameAs.has(rawUrl)) {
          err('IDENTITY_SAME_AS_DUPLICATE', `identity.same_as[${idx}] está duplicada: ${rawUrl}`);
        } else {
          seenSameAs.add(rawUrl);
        }
      });
    }
  }

  const publishedMs = parseDateTimeWithTz(manifest.published_at);
  const expiresMs = parseDateTimeWithTz(manifest.expires_at);
  // En draft los relojes están inactivos (SPEC §2.1): published_at/expires_at pueden
  // ser null o de plantilla; no se exigen ni se comparan. sign --approve los fija.
  if (!draft && Number.isNaN(publishedMs)) err('PUBLISHED_AT_INVALID', 'published_at debe ser ISO-8601 con zona explícita');
  if (!draft && Number.isNaN(expiresMs)) err('EXPIRES_AT_INVALID', 'expires_at debe ser ISO-8601 con zona explícita');
  if (!draft && !Number.isNaN(publishedMs) && !Number.isNaN(expiresMs)) {
    if (expiresMs - publishedMs !== MANIFEST_TTL_DAYS * DAY_MS) {
      err('TTL_NOT_90D', `expires_at debe ser exactamente published_at + ${MANIFEST_TTL_DAYS}d (TTL trimestral)`);
    }
    // Un published_at futuro extendería la vigencia años más allá del TTL de 90d:
    // se tolera solo el desfase de reloj (5 min), no una fecha de publicación futura.
    if (!Number.isNaN(atMs) && publishedMs > atMs + PUBLISHED_FUTURE_TOLERANCE_MS) {
      err('PUBLISHED_IN_FUTURE', `published_at (${manifest.published_at}) está en el futuro respecto del instante de validación (tolerancia ${PUBLISHED_FUTURE_TOLERANCE_MS / 60000} min por desfase de reloj)`);
    }
    if (!Number.isNaN(atMs) && atMs > expiresMs) err('EXPIRED', `manifiesto expirado el ${manifest.expires_at}; requiere re-firma trimestral`);
    if (!Number.isNaN(atMs) && atMs <= expiresMs && expiresMs - atMs < 14 * DAY_MS) {
      warnings.push({ code: 'RENEWAL_DUE_SOON', message: 'el manifiesto vence en menos de 14 días; planificar re-firma' });
    }
  }

  const capabilities = Array.isArray(manifest.capabilities) ? manifest.capabilities : null;
  if (!capabilities) {
    err('CAPABILITIES_INVALID', 'capabilities debe ser un arreglo');
  } else {
    if (capabilities.length === 0) err('CAPABILITIES_EMPTY', 'capabilities no puede estar vacío: declara al menos 1 capacidad');
    if (capabilities.length > MAX_CAPABILITIES) {
      err('CAPABILITIES_MAX', `máximo ${MAX_CAPABILITIES} capacidades principales, recibidas: ${capabilities.length}`);
    }
    const seen = new Set();
    capabilities.forEach((cap, i) => {
      const at = `capabilities[${i}]`;
      if (!isPlainObject(cap)) return err('CAPABILITY_INVALID', `${at} debe ser un objeto`);
      checkUnknownFields(cap, ['id', 'title', 'description', 'proofs', 'published_since'], at);
      if (typeof cap.id !== 'string' || cap.id.length > MAX_SLUG_CHARS || !SLUG_RE.test(cap.id)) err('CAPABILITY_ID', `${at}.id debe ser slug [a-z0-9-] de máximo ${MAX_SLUG_CHARS} caracteres`);
      else if (seen.has(cap.id)) err('CAPABILITY_ID_DUPLICATE', `${at}.id duplicado: "${cap.id}"`);
      else seen.add(cap.id);
      if (!nonEmptyString(cap.title)) err('CAPABILITY_FIELD', `${at}.title es obligatorio`);
      checkStringLength(cap.title, `${at}.title`, MAX_TITLE_CHARS);
      if (!nonEmptyString(cap.description)) err('CAPABILITY_FIELD', `${at}.description es obligatoria`);
      checkStringLength(cap.description, `${at}.description`, MAX_DESCRIPTION_CHARS);
      if (!Array.isArray(cap.proofs) || cap.proofs.length === 0) {
        err('PROOF_MISSING', `${at}.proofs exige al menos 1 enlace de evidencia verificable`);
      } else {
        if (cap.proofs.length > MAX_PROOFS_PER_CAPABILITY) {
          err('PROOFS_MAX', `${at}.proofs admite máximo ${MAX_PROOFS_PER_CAPABILITY} evidencias, recibidas: ${cap.proofs.length}`);
        }
        cap.proofs.forEach((proof, j) => {
          if (isPlainObject(proof)) checkUnknownFields(proof, ['type', 'url', 'content_sha256', 'captured_at'], `${at}.proofs[${j}]`);
          if (!isPlainObject(proof) || !nonEmptyString(proof.type)) err('PROOF_TYPE', `${at}.proofs[${j}].type es obligatorio`);
          else checkStringLength(proof.type, `${at}.proofs[${j}].type`, MAX_PROOF_TYPE_CHARS);
          checkStringLength(proof?.url, `${at}.proofs[${j}].url`, MAX_URL_CHARS);
          let url = null;
          try { url = new URL(proof?.url); } catch { url = null; }
          // Sin whitespace/control en la URL (donde \n/\t no corresponden; el parser los eliminaría en silencio).
          const urlHasWhitespace = typeof proof?.url === 'string' && /[\s\u0000-\u001F\u007F]/.test(proof.url);
          if (!url || url.protocol !== 'https:' || urlHasWhitespace) err('PROOF_NOT_HTTPS', `${at}.proofs[${j}].url debe ser una URL https:// válida`);
          else if (url.username !== '' || url.password !== '') err('URL_CREDENTIALS', `${at}.proofs[${j}].url no debe contener credenciales embebidas (username/password en la URL)`);
          // S5 (v0.1.2): integridad opcional para evidencias estáticas; ausentes = URL dinámica.
          if (isPlainObject(proof) && proof.content_sha256 !== undefined
            && (typeof proof.content_sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(proof.content_sha256))) {
            err('PROOF_CONTENT_SHA256', `${at}.proofs[${j}].content_sha256 debe ser 64 caracteres hex en minúsculas`);
          }
          if (isPlainObject(proof) && proof.captured_at !== undefined && !isValidUtcDateTime(proof.captured_at)) {
            err('PROOF_CAPTURED_AT', `${at}.proofs[${j}].captured_at debe ser ISO-8601 UTC con Z (ej. 2026-12-11T15:04:05Z)`);
          }
        });
      }
      if (!isValidYmd(cap.published_since)) {
        err('CAPABILITY_DATE_INVALID', `${at}.published_since debe ser fecha YYYY-MM-DD válida`);
      } else if (!draft && typeof manifest.published_at === 'string' && cap.published_since > manifest.published_at.slice(0, 10)) {
        err('CAPABILITY_SINCE_FUTURE', `${at}.published_since (${cap.published_since}) es posterior a published_at`);
      }
    });
  }

  if (!Array.isArray(manifest.needs)) {
    err('NEEDS_INVALID', 'needs debe ser un arreglo (vacío si no buscas nada ahora)');
  } else {
    if (manifest.needs.length > MAX_NEEDS) {
      err('NEEDS_MAX', `máximo ${MAX_NEEDS} necesidades declaradas, recibidas: ${manifest.needs.length}`);
    }
    const seen = new Set();
    manifest.needs.forEach((need, i) => {
      const at = `needs[${i}]`;
      if (!isPlainObject(need)) return err('NEED_INVALID', `${at} debe ser un objeto`);
      checkUnknownFields(need, ['id', 'status', 'title', 'criteria'], at);
      if (typeof need.id !== 'string' || need.id.length > MAX_SLUG_CHARS || !SLUG_RE.test(need.id)) err('NEED_ID', `${at}.id debe ser slug [a-z0-9-] de máximo ${MAX_SLUG_CHARS} caracteres`);
      else if (seen.has(need.id)) err('NEED_ID_DUPLICATE', `${at}.id duplicado: "${need.id}"`);
      else seen.add(need.id);
      if (!NEED_STATUSES.includes(need.status)) err('NEED_STATUS', `${at}.status debe ser uno de ${NEED_STATUSES.join('/')}`);
      if (!nonEmptyString(need.title)) err('NEED_FIELD', `${at}.title es obligatorio`);
      checkStringLength(need.title, `${at}.title`, MAX_TITLE_CHARS);
      if (!nonEmptyString(need.criteria)) err('NEED_FIELD', `${at}.criteria es obligatorio`);
      checkStringLength(need.criteria, `${at}.criteria`, MAX_CRITERIA_CHARS);
    });
  }

  // standards (opcional): normativas declaradas, máx. 10 entradas con evidencia HTTPS.
  if (manifest.standards !== undefined) {
    if (!Array.isArray(manifest.standards)) {
      err('STANDARDS_INVALID', 'standards debe ser un arreglo si está presente');
    } else {
      if (manifest.standards.length > MAX_STANDARDS_ENTRIES) {
        err('STANDARDS_MAX', `standards admite máximo ${MAX_STANDARDS_ENTRIES} entradas, recibidas: ${manifest.standards.length}`);
      }
      const allowedKeys = ['code', 'category', 'title', 'scope', 'verification', 'evidence_url'];
      manifest.standards.forEach((std, i) => {
        const at = `standards[${i}]`;
        if (!isPlainObject(std)) return err('STANDARD_INVALID', `${at} debe ser un objeto`);
        for (const k of Object.keys(std)) {
          if (!allowedKeys.includes(k)) err('STANDARD_FIELD', `${at}.${k} no está permitido (additionalProperties: false)`);
        }
        if (typeof std.code !== 'string' || std.code.length > MAX_STANDARD_CODE_CHARS || !STANDARD_CODE_RE.test(std.code)) {
          err('STANDARD_CODE', `${at}.code debe ser slug [a-z0-9-.] de máximo ${MAX_STANDARD_CODE_CHARS} caracteres como "wcag-2.1-aa"`);
        }
        if (!STANDARD_CATEGORIES.includes(std.category)) {
          err('STANDARD_CATEGORY', `${at}.category debe ser uno de ${STANDARD_CATEGORIES.join('/')}`);
        }
        if (!nonEmptyString(std.title)) err('STANDARD_FIELD', `${at}.title es obligatorio`);
        checkStringLength(std.title, `${at}.title`, MAX_TITLE_CHARS);
        if (!nonEmptyString(std.scope)) err('STANDARD_FIELD', `${at}.scope es obligatorio`);
        checkStringLength(std.scope, `${at}.scope`, MAX_SCOPE_CHARS);
        if (!STANDARD_VERIFICATIONS.includes(std.verification)) {
          err('STANDARD_VERIFICATION', `${at}.verification debe ser "automated_web" o "public_record"`);
        }
        checkStringLength(std.evidence_url, `${at}.evidence_url`, MAX_URL_CHARS);
        let url = null;
        try { url = new URL(std.evidence_url); } catch { url = null; }
        const urlHasWhitespace = typeof std.evidence_url === 'string' && /[\s\u0000-\u001F\u007F]/.test(std.evidence_url);
        if (!url || url.protocol !== 'https:' || urlHasWhitespace) err('STANDARD_EVIDENCE_URL', `${at}.evidence_url debe ser una URL https:// válida`);
        else if (url.username !== '' || url.password !== '') err('URL_CREDENTIALS', `${at}.evidence_url no debe contener credenciales embebidas (username/password en la URL)`);
      });
    }
  }

  const channel = isPlainObject(manifest.contact_channel) ? manifest.contact_channel : {};
  checkUnknownFields(channel, ['type', 'path', 'close_path'], 'contact_channel');
  if (channel.type !== 'web_form') err('CONTACT_CHANNEL_TYPE', 'contact_channel.type debe ser "web_form" en B2B-HM/0.1');
  if (!isValidContactPath(channel.path)) err('CONTACT_CHANNEL_PATH', 'contact_channel.path debe partir con /, no empezar con // (protocol-relative) y sin whitespace/control/backslash');
  if (channel.close_path !== undefined && !isValidContactPath(channel.close_path)) {
    err('CONTACT_CHANNEL_PATH', 'contact_channel.close_path debe partir con /, no empezar con // (protocol-relative) y sin whitespace/control/backslash');
  }

  const policy = isPlainObject(manifest.contact_policy) ? manifest.contact_policy : {};
  checkUnknownFields(policy, ['response_sla_hours', 'business_hours', 'allowed_intents', 'cadence_limits', 'reciprocity_pact'], 'contact_policy');
  if (!Number.isInteger(policy.response_sla_hours)) {
    err('SLA_INVALID', 'contact_policy.response_sla_hours debe ser un entero de horas hábiles');
  } else if (policy.response_sla_hours > MAX_RESPONSE_SLA_HOURS) {
    err('SLA_EXCEEDS_72', `response_sla_hours=${policy.response_sla_hours} supera el máximo de ${MAX_RESPONSE_SLA_HOURS}h (SPEC §5)`);
  } else if (policy.response_sla_hours < 1) {
    err('SLA_INVALID', 'response_sla_hours debe ser >= 1');
  }
  if (!nonEmptyString(policy.business_hours)) err('POLICY_FIELD', 'contact_policy.business_hours es obligatorio');
  checkStringLength(policy.business_hours, 'contact_policy.business_hours', MAX_BUSINESS_HOURS_CHARS);
  if (!nonEmptyString(policy.reciprocity_pact)) err('POLICY_FIELD', 'contact_policy.reciprocity_pact es obligatorio');
  checkStringLength(policy.reciprocity_pact, 'contact_policy.reciprocity_pact', MAX_PACT_CHARS);
  const intents = isPlainObject(policy.allowed_intents) ? policy.allowed_intents : {};
  checkUnknownFields(intents, ['active_need_response', 'contextual_pitch', 'partnership_inquiry', 'newsletters_and_marketing'], 'contact_policy.allowed_intents');
  for (const key of ['active_need_response', 'contextual_pitch', 'partnership_inquiry', 'newsletters_and_marketing']) {
    if (typeof intents[key] !== 'boolean') err('POLICY_INTENT', `contact_policy.allowed_intents.${key} debe ser boolean`);
  }
  const cadence = isPlainObject(policy.cadence_limits) ? policy.cadence_limits : {};
  checkUnknownFields(cadence, ['max_follow_ups', 'follow_up_delay_days', 'rejection_cooldown_days'], 'contact_policy.cadence_limits');
  for (const key of ['max_follow_ups', 'follow_up_delay_days', 'rejection_cooldown_days']) {
    if (!Number.isInteger(cadence[key]) || cadence[key] < 0) err('POLICY_CADENCE', `contact_policy.cadence_limits.${key} debe ser entero >= 0`);
    else if (cadence[key] > CADENCE_MAX[key]) err('POLICY_CADENCE', `contact_policy.cadence_limits.${key} supera el máximo de ${CADENCE_MAX[key]} (tope v0.1.2 del schema público)`);
  }

  const governance = isPlainObject(manifest.governance) ? manifest.governance : {};
  checkUnknownFields(governance, ['capability_lock_days', 'relisting_cooldown_days'], 'governance');
  if (governance.capability_lock_days !== CAPABILITY_LOCK_DAYS) {
    err('GOVERNANCE_LOCK', `governance.capability_lock_days debe ser ${CAPABILITY_LOCK_DAYS} en B2B-HM/0.1`);
  }
  if (governance.relisting_cooldown_days !== RELISTING_COOLDOWN_DAYS) {
    err('GOVERNANCE_COOLDOWN', `governance.relisting_cooldown_days debe ser ${RELISTING_COOLDOWN_DAYS} en B2B-HM/0.1`);
  }

  const trust = isPlainObject(manifest.trust) ? manifest.trust : {};
  checkUnknownFields(trust, ['dns_verification_host', 'key_id', 'public_key', 'manifest_hash', 'previous_hash', 'signature', 'peer_attestations', 'verification_level'], 'trust');
  // v0.2 (escalera de adopción): verification_level "level-0" declara un manifiesto
  // de solo descubrimiento (sin llave ni firma): se omite la verificación
  // criptográfica de trust, igual que en draft. Level 1/2 exigen firma completa.
  const level0 = trust.verification_level === 'level-0';
  if (trust.verification_level !== undefined && !['level-0', 'level-1', 'level-2'].includes(trust.verification_level)) {
    err('VERIFICATION_LEVEL_INVALID', `trust.verification_level debe ser "level-0", "level-1" o "level-2", recibido: ${JSON.stringify(trust.verification_level)}`);
  }
  if (level0 && !draft && trust.public_key !== null && trust.public_key !== undefined) {
    warnings.push({ code: 'LEVEL0_KEY_IGNORED', message: 'verification_level "level-0": la trust pública no se verifica (sin anclaje DNS); no confíes en la firma declarada sin subir a Nivel 1/2' });
  }
  // En draft, trust.manifest_hash / trust.signature / trust.public_key pueden ser null
  // (sin firma ni hash sellado todavía, SPEC §2.1): se omite toda la verificación
  // criptográfica y de formatos de trust. En published se exige todo, como siempre.
  let pubB64 = null;
  if (!draft && !level0) {
    if (domainOk && trust.dns_verification_host !== `_b2b-hm.${identity.domain}`) {
      err('DNS_HOST_MISMATCH', `trust.dns_verification_host debe ser "_b2b-hm.${identity.domain}"`);
    }
    pubB64 = typeof trust.public_key === 'string' && ED25519_RE.test(trust.public_key)
      ? trust.public_key.slice('ed25519:'.length) : null;
    if (!pubB64) err('PUBLIC_KEY_FORMAT', 'trust.public_key debe tener formato ed25519:<base64url SPKI DER>');
    else {
      try { parsePublicKeyB64Url(pubB64); } catch { err('PUBLIC_KEY_INVALID', 'trust.public_key no es una llave pública Ed25519 válida'); }
    }
    const hashOk = typeof trust.manifest_hash === 'string' && SHA256_RE.test(trust.manifest_hash);
    if (!hashOk) err('MANIFEST_HASH_FORMAT', 'trust.manifest_hash debe tener formato sha256:<64 hex>');
    if (!(trust.previous_hash === null || (typeof trust.previous_hash === 'string' && SHA256_RE.test(trust.previous_hash)))) {
      err('PREVIOUS_HASH_FORMAT', 'trust.previous_hash debe ser null o sha256:<64 hex>');
    }
    const sigB64 = typeof trust.signature === 'string' && ED25519_RE.test(trust.signature)
      ? trust.signature.slice('ed25519:'.length) : null;
    if (!sigB64) err('SIGNATURE_FORMAT', 'trust.signature debe tener formato ed25519:<base64url>');

    // Un string no canonizable (surrogate solitario, ya marcado S1) no debe
    // hacer explotar la validación: sin hash recomputable no hay comparación posible.
    let recomputed = null;
    try { recomputed = computeManifestHash(manifest); } catch { recomputed = null; }
    if (recomputed !== null && hashOk && trust.manifest_hash !== `sha256:${recomputed}`) {
      err('HASH_MISMATCH', 'trust.manifest_hash no coincide con el SHA-256 canónico del contenido');
    }
    if (recomputed !== null && pubB64 && sigB64 && !verifyManifestHashHex(recomputed, pubB64, sigB64)) {
      err('SIGNATURE_INVALID', 'trust.signature no verifica contra trust.public_key sobre el manifest_hash');
    }
  }
  // S3 (v0.1.2): kid opcional y retrocompatible. Si está, debe ser el kid real de
  // la llave embebida (formato siempre; coincidencia cuando hay llave parseable).
  if (trust.key_id !== undefined && trust.key_id !== null) {
    if (typeof trust.key_id !== 'string' || !KID_RE.test(trust.key_id)) {
      err('TRUST_KEY_ID_FORMAT', 'trust.key_id debe ser 16 caracteres hex en minúsculas (kid = SHA-256(public_key)[:16])');
    } else if (pubB64 && trust.key_id !== kidFromPublicKeyB64Url(pubB64)) {
      err('KEY_ID_MISMATCH', 'trust.key_id no coincide con el kid calculado desde trust.public_key');
    }
  }
  if (!Array.isArray(trust.peer_attestations)) err('PEER_ATTESTATIONS', 'trust.peer_attestations debe ser un arreglo (vacío si aún no tienes atestaciones)');
  else {
    trust.peer_attestations.forEach((entry, i) => {
      const at = `trust.peer_attestations[${i}]`;
      if (!isPlainObject(entry)) {
        err('PEER_ATTESTATIONS', `${at} debe ser un objeto`);
        return;
      }
      checkUnknownFields(entry, ['domain', 'manifest_hash', 'signature'], at);
      if (typeof entry.domain !== 'string' || !HOSTNAME_RE.test(entry.domain)) {
        err('PEER_ATTESTATIONS', `${at}.domain debe ser un hostname válido`);
      }
      if (typeof entry.manifest_hash !== 'string' || !SHA256_RE.test(entry.manifest_hash)) {
        err('PEER_ATTESTATIONS', `${at}.manifest_hash debe tener formato sha256:<64 hex>`);
      }
      if (typeof entry.signature !== 'string' || !ED25519_RE.test(entry.signature)) {
        err('PEER_ATTESTATIONS', `${at}.signature debe tener formato ed25519:<base64url>`);
      }
    });
  }

  // Lock de 30d: contra el manifiesto previo no se puede retirar ni alterar una capacidad antes de tiempo.
  const previous = isPlainObject(options.previous) ? options.previous : null;
  if (!draft && previous) {
    const prevHash = previous.trust?.manifest_hash;
    if (typeof prevHash === 'string' && trust.previous_hash !== prevHash) {
      err('PREVIOUS_HASH_MISMATCH', 'trust.previous_hash no encadena con el manifest_hash del manifiesto previo entregado');
    }
    const currentById = new Map((capabilities ?? []).filter(isPlainObject).map((c) => [c.id, c]));
    const prevCaps = Array.isArray(previous.capabilities) ? previous.capabilities : [];
    if (!Number.isNaN(publishedMs)) {
      for (const prevCap of prevCaps) {
        if (!isPlainObject(prevCap) || !isValidYmd(prevCap.published_since)) continue;
        const ageDays = wholeDaysBetween(ymdToMs(prevCap.published_since), publishedMs);
        const current = currentById.get(prevCap.id);
        if (!current) {
          if (ageDays < CAPABILITY_LOCK_DAYS) {
            err('LOCK_VIOLATION_REMOVED', `capacidad "${prevCap.id}" retirada a los ${ageDays}d de su publicación (< ${CAPABILITY_LOCK_DAYS}d de permanencia mínima)`);
          }
        } else {
          const pick = (c) => {
            const obj = { title: c.title, description: c.description, proofs: c.proofs, published_since: c.published_since };
            try { return canonicalStringify(obj); } catch { return JSON.stringify(obj); }
          };
          if (pick(prevCap) !== pick(current) && ageDays < CAPABILITY_LOCK_DAYS) {
            err('LOCK_VIOLATION_CHANGED', `capacidad "${prevCap.id}" modificada dentro de su lock de ${CAPABILITY_LOCK_DAYS}d (edad ${ageDays}d)`);
          }
        }
      }
    }
  }

  // Cooldown de 180d: re-publicar un id retirado exige 180d desde su remoción registrada.
  const history = Array.isArray(options.history) ? options.history : [];
  const removals = [];
  for (const snap of history) {
    if (!isPlainObject(snap) || !Array.isArray(snap.removed_capabilities)) continue;
    for (const r of snap.removed_capabilities) {
      if (isPlainObject(r) && typeof r.id === 'string') removals.push(r);
    }
  }
  if (previous && Array.isArray(previous.removed_capabilities)) {
    for (const r of previous.removed_capabilities) if (isPlainObject(r) && typeof r.id === 'string') removals.push(r);
  }
  if (!draft && capabilities && removals.length > 0) {
    for (const cap of capabilities) {
      if (!isPlainObject(cap) || !isValidYmd(cap.published_since)) continue;
      for (const r of removals) {
        if (r.id !== cap.id) continue;
        const removedMs = parseInstantFlexible(r.removed_at);
        if (Number.isNaN(removedMs)) continue;
        const sinceMs = ymdToMs(cap.published_since);
        const diffDays = wholeDaysBetween(removedMs, sinceMs);
        // H-02 (v0.1.3): sin condicionar a diffDays >= 0 — un published_since
        // ANTERIOR al retiro también viola el cooldown (si es < removed_at + 180d).
        if (diffDays < RELISTING_COOLDOWN_DAYS) {
          err('COOLDOWN_VIOLATION', diffDays >= 0
            ? `capacidad "${cap.id}" re-publicada a los ${diffDays}d de su retiro (< ${RELISTING_COOLDOWN_DAYS}d de cooldown)`
            : `capacidad "${cap.id}" re-publicada con published_since (${cap.published_since}) anterior a su retiro (${r.removed_at}): se exige published_since >= removed_at + ${RELISTING_COOLDOWN_DAYS}d`);
        }
      }
    }
  }

  const dnsRecords = !draft && !level0
    ? (Array.isArray(options.dnsTxts) && options.dnsTxts.length > 0
      ? options.dnsTxts.filter((r) => typeof r === 'string' && r.length > 0)
      : (typeof options.dnsTxt === 'string' && options.dnsTxt.length > 0 ? [options.dnsTxt] : []))
    : [];
  if (dnsRecords.length > 0) {
    // Rotación suave (SPEC §8): pueden coexistir K1 y K2; basta UN registro conforme.
    const parsed = dnsRecords.map((txt) => parseDnsTxtValue(txt));
    const candidates = parsed.filter((f) => f && (f.v === DNS_TXT_VERSION || String(f.v ?? '').startsWith('b2b-hm')));
    // S3: con trust.key_id, el emparejamiento va primero por kid (rotación K1/K2):
    // un TXT con kid explícito distinto nunca calza, aunque la p= coincida;
    // un TXT legacy sin kid sigue calzando por p= (retrocompatible).
    const keyId = typeof trust.key_id === 'string' && KID_RE.test(trust.key_id) ? trust.key_id : null;
    const matches = (f) => {
      if (!(f && f.v === DNS_TXT_VERSION && f.k === 'ed25519' && f.p && (!pubB64 || f.p === pubB64))) return false;
      if (keyId && f.kid !== undefined) return f.kid === keyId;
      return true;
    };
    if (!candidates.some(matches)) {
      if (candidates.length === 0) {
        err('DNS_VERSION', `TXT DNS: se esperaba v=${DNS_TXT_VERSION}`);
      } else if (!candidates.some((f) => f.p)) {
        err('DNS_KEY_MISSING', 'TXT DNS sin parámetro p=<llave pública>');
      } else if (!candidates.some((f) => f.v === DNS_TXT_VERSION && f.k === 'ed25519')) {
        err('DNS_ALGO', 'TXT DNS: se esperaba k=ed25519');
      } else if (pubB64 && keyId && candidates.some((f) => f.p === pubB64)) {
        err('DNS_KID_MISMATCH', 'un TXT coincide en p= pero su kid= no coincide con trust.key_id (slot de rotación incorrecto)');
      } else if (pubB64) {
        err('DNS_MISMATCH', 'ningún TXT DNS p= coincide con trust.public_key del manifiesto');
      }
    }
  }

  return { valid: errors.length === 0, errors, warnings };
}

// =====================================================================
// B2B-HM v0.2 (T-216): escalera de adopción Niveles 0/1/2, recibos
// co-firmados (flujo de 2 pasos) y métricas anti-Sybil.
// Definiciones normativas en SPEC.md §12.
// =====================================================================

function isPrivateOrReservedHost(host) {
  const h = normalizeHost(host);
  if (!h) return true;
  if (h === 'localhost' || h.endsWith('.local') || h.endsWith('.internal')) return true;
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  if (h.includes(':')) {
    const v6 = h.replace(/^\[|\]$/g, '');
    if (v6 === '::1' || v6 === '::') return true;
    if (/^(fe[89ab]|fc|fd)/.test(v6)) return true;
    return false;
  }
  return false;
}

/**
 * Guard anti-SSRF para cualquier URL que el protocolo vaya a descargar
 * (manifiesto well-known, manifest_url de Nivel 2, <link> de Nivel 0):
 * solo HTTPS, sin credenciales, sin hosts privados/reservados y, salvo
 * Nivel 2, en el mismo dominio declarado.
 */
export function assertSafeHttpsUrl(urlString, { expectedHost = null, allowExternalHost = false } = {}) {
  let url;
  try { url = new URL(urlString); } catch { throw new Error(`SSRF_BLOCKED: URL inválida: ${urlString}`); }
  if (url.protocol !== 'https:') throw new Error(`SSRF_BLOCKED: solo se permite https:// (recibido: ${url.protocol}//)`);
  if (url.username !== '' || url.password !== '') throw new Error('SSRF_BLOCKED: la URL no debe contener credenciales embebidas');
  if (isPrivateOrReservedHost(url.hostname)) throw new Error(`SSRF_BLOCKED: host privado/reservado bloqueado: ${url.hostname}`);
  if (expectedHost && !allowExternalHost && normalizeHost(url.hostname) !== normalizeHost(expectedHost)) {
    throw new Error(`ORIGIN_MISMATCH: se esperaba el host ${expectedHost} y llegó ${url.hostname}`);
  }
  return url;
}

async function defaultDnsResolver(host) {
  const { resolveTxt } = await import('node:dns/promises');
  const records = await resolveTxt(host);
  return records.map((chunks) => (Array.isArray(chunks) ? chunks.join('') : String(chunks)));
}

async function resolveDnsTxts(host, options = {}) {
  const resolver = typeof options.dnsResolver === 'function' ? options.dnsResolver : defaultDnsResolver;
  try {
    const out = await resolver(host);
    if (!Array.isArray(out)) return [];
    return out.map((r) => (Array.isArray(r) ? r.join('') : String(r))).filter((r) => r.length > 0);
  } catch {
    return null;
  }
}

function txtPublicKeyCandidates(txts) {
  if (!Array.isArray(txts)) return [];
  const out = [];
  for (const txt of txts) {
    const f = parseDnsTxtValue(txt);
    if (f && f.p && (f.k === undefined || f.k === 'ed25519') && String(f.v ?? '').startsWith('b2b-hm')) out.push(f.p);
  }
  return out;
}

/** Extrae el primer bloque embebido Nivel 0 de un HTML (SPEC §12.1). Devuelve el JSON parseado o null. */
export function extractEmbeddedManifest(html) {
  if (typeof html !== 'string') return null;
  const m = /<script[^>]*\btype\s*=\s*["']application\/b2b-handshake\+json["'][^>]*>([\s\S]*?)<\/script>/i.exec(html);
  if (!m) return null;
  return JSON.parse(m[1].trim());
}

/** Extrae el href de `<link rel="b2b-handshake">` resolviéndolo contra la URL base. Devuelve URL o null. */
export function extractManifestLink(html, baseUrl) {
  if (typeof html !== 'string') return null;
  const tagRe = /<link\b[^>]*>/gi;
  let tag;
  while ((tag = tagRe.exec(html)) !== null) {
    const rel = /\brel\s*=\s*["']([^"']+)["']/i.exec(tag[0])?.[1] ?? '';
    if (!rel.toLowerCase().split(/\s+/).includes('b2b-handshake')) continue;
    const href = /\bhref\s*=\s*["']([^"']+)["']/i.exec(tag[0])?.[1];
    if (!href) continue;
    return new URL(href, baseUrl);
  }
  return null;
}

/**
 * Descubrimiento en cascada (SPEC §12.1): Nivel 1 (/.well-known/) →
 * Nivel 2 (manifest_url en TXT DNS) → Nivel 0 (<link> o <script> embebido).
 * opciones inyectables para tests: { fetchImpl, dnsResolver, timeoutMs }.
 * Devuelve { domain, level, method, manifest, manifestUrl, dnsTxts }.
 */
export async function discoverManifest(domainInput, options = {}) {
  const domain = normalizeHost(domainInput);
  if (!domain || !HOSTNAME_RE.test(domain)) throw new Error(`dominio inválido: ${JSON.stringify(domainInput)}`);
  const fetchImpl = typeof options.fetchImpl === 'function' ? options.fetchImpl : globalThis.fetch;
  if (typeof fetchImpl !== 'function') throw new Error('discoverManifest requiere fetch (options.fetchImpl)');
  const timeoutMs = options.timeoutMs ?? 9000;

  async function fetchText(urlString, { maxBytes, expectedHost = null, allowExternalHost = false }) {
    const url = assertSafeHttpsUrl(urlString, { expectedHost, allowExternalHost });
    const controller = typeof AbortController === 'function' ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
    let resp;
    try {
      resp = await fetchImpl(url.href, {
        redirect: 'follow',
        headers: { accept: 'application/json, text/html;q=0.9' },
        ...(controller ? { signal: controller.signal } : {}),
      });
    } finally {
      if (timer) clearTimeout(timer);
    }
    if (!resp || resp.ok === false) throw new Error(`HTTP ${resp?.status ?? 'sin respuesta'} al descargar ${url.href}`);
    const finalUrl = typeof resp.url === 'string' && resp.url ? resp.url : url.href;
    assertSafeHttpsUrl(finalUrl, { expectedHost, allowExternalHost });
    let text;
    if (typeof resp.arrayBuffer === 'function') {
      const buf = Buffer.from(await resp.arrayBuffer());
      if (buf.length > maxBytes) throw new Error(`respuesta demasiado grande (${buf.length} > ${maxBytes} bytes): ${url.href}`);
      text = buf.toString('utf8');
    } else if (typeof resp.text === 'function') {
      text = await resp.text();
      if (Buffer.byteLength(text, 'utf8') > maxBytes) throw new Error(`respuesta demasiado grande (> ${maxBytes} bytes): ${url.href}`);
    } else {
      throw new Error(`respuesta sin cuerpo legible: ${url.href}`);
    }
    return { text, finalUrl };
  }

  async function fetchJson(urlString, opts) {
    const { text, finalUrl } = await fetchText(urlString, opts);
    try { return { manifest: JSON.parse(text), finalUrl }; }
    catch { throw new Error(`JSON inválido en ${finalUrl}`); }
  }

  // Nivel 1 — estándar .well-known/
  const wellKnownUrl = `https://${domain}/.well-known/b2b-handshake.json`;
  try {
    const { manifest, finalUrl } = await fetchJson(wellKnownUrl, { maxBytes: MAX_MANIFEST_BYTES, expectedHost: domain });
    if (isPlainObject(manifest)) {
      return { domain, level: 1, method: 'well-known', manifest, manifestUrl: finalUrl, dnsTxts: (await resolveDnsTxts(`_b2b-hm.${domain}`, options)) ?? [] };
    }
  } catch { /* se sigue la cascada */ }

  // Nivel 2 — manifest_url anclado en DNS TXT (almacenamiento delegado)
  const dnsTxts = (await resolveDnsTxts(`_b2b-hm.${domain}`, options)) ?? [];
  const delegated = dnsTxts.map((t) => parseDnsTxtValue(t)).find((f) => f && f.manifest_url && f.p);
  if (delegated) {
    const { manifest, finalUrl } = await fetchJson(delegated.manifest_url, { maxBytes: MAX_MANIFEST_BYTES, expectedHost: domain, allowExternalHost: true });
    return { domain, level: 2, method: 'dns-manifest-url', manifest, manifestUrl: finalUrl, dnsTxts };
  }

  // Nivel 0 — descubrimiento sin DNS ni llaves: <script> embebido o <link> al mismo host
  const homeUrl = `https://${domain}/`;
  const { text: html } = await fetchText(homeUrl, { maxBytes: MAX_HTML_BYTES, expectedHost: domain });
  try {
    const embedded = extractEmbeddedManifest(html);
    if (isPlainObject(embedded)) return { domain, level: 0, method: 'embedded-script', manifest: embedded, manifestUrl: homeUrl, dnsTxts };
  } catch { /* JSON embebido inválido: se intenta <link> antes de rendirse */ }
  const link = extractManifestLink(html, homeUrl);
  if (link) {
    const { manifest, finalUrl } = await fetchJson(link.href, { maxBytes: MAX_MANIFEST_BYTES, expectedHost: domain });
    return { domain, level: 0, method: 'link', manifest, manifestUrl: finalUrl, dnsTxts };
  }
  throw new Error(`discoverManifest: no se encontró manifiesto en ${domain} (Nivel 1 /.well-known/, Nivel 2 manifest_url ni Nivel 0 <link>/<script>)`);
}

// ---------- Recibos co-firmados (SPEC §12.2) ----------

/**
 * Payload canónico que firman AMBAS partes: JCS del recibo sin `signatures`,
 * con protocol normalizado a B2B-HM-RECEIPT/0.2 y counterparty.key_fingerprint
 * en null (la huella se completa al aceptar; el verificador comprueba que
 * coincida con la llave DNS vigente de la contraparte).
 */
export function receiptSigningPayload(receipt) {
  const payload = clone(receipt);
  delete payload.signatures;
  payload.protocol = RECEIPT_PROTOCOL;
  if (isPlainObject(payload.counterparty)) payload.counterparty = { ...payload.counterparty, key_fingerprint: null };
  return payload;
}

export function signReceiptPayload(receipt, privateKeyPem) {
  const bytes = Buffer.from(`${SIGN_RECEIPT_PREFIX}${canonicalStringify(receiptSigningPayload(receipt))}`, 'utf8');
  return cryptoSign(null, bytes, createPrivateKey(privateKeyPem)).toString('base64url');
}

export function verifyReceiptSignature(receipt, publicKeyB64Url, signatureB64Url) {
  try {
    const bytes = Buffer.from(`${SIGN_RECEIPT_PREFIX}${canonicalStringify(receiptSigningPayload(receipt))}`, 'utf8');
    return cryptoVerify(null, bytes, parsePublicKeyB64Url(publicKeyB64Url), Buffer.from(signatureB64Url, 'base64url'));
  } catch {
    return false;
  }
}

/** Hash de cadena: SHA-256 (JCS) del recibo final sin signatures, protocol normalizado. */
export function computeReceiptHash(receipt) {
  const payload = clone(receipt);
  delete payload.signatures;
  payload.protocol = RECEIPT_PROTOCOL;
  return `sha256:${createHash('sha256').update(canonicalStringify(payload), 'utf8').digest('hex')}`;
}

function validateParty(party, path, { fingerprintMayBeNull }, err, checkUnknownFields) {
  if (!isPlainObject(party)) { err('PARTY_INVALID', `${path} debe ser un objeto { domain, key_fingerprint }`); return; }
  checkUnknownFields(party, ['domain', 'key_fingerprint'], path);
  if (typeof party.domain !== 'string' || !HOSTNAME_RE.test(party.domain)) err('PARTY_DOMAIN', `${path}.domain debe ser un hostname válido: ${JSON.stringify(party.domain)}`);
  if (party.key_fingerprint === null && fingerprintMayBeNull) return;
  if (typeof party.key_fingerprint !== 'string' || !SHA256_RE.test(party.key_fingerprint)) {
    err('PARTY_FINGERPRINT', `${path}.key_fingerprint debe ser null (solo en solicitud) o sha256:<64 hex>`);
  }
}

/** Validación estructural de HandshakeRequest/Receipt (additionalProperties: false). */
export function validateReceiptStructure(receipt, { expect = 'receipt', at } = {}) {
  const errors = [];
  const warnings = [];
  const err = (code, message) => errors.push({ code, message });
  if (!isPlainObject(receipt)) return { valid: false, errors: [{ code: 'NOT_OBJECT', message: 'el recibo debe ser un objeto JSON' }], warnings };
  const checkUnknownFields = (obj, allowed, path) => {
    if (!isPlainObject(obj)) return;
    for (const k of Object.keys(obj)) if (!allowed.includes(k)) err('UNKNOWN_FIELD', `${path}.${k} no está permitido (additionalProperties: false)`);
  };
  try {
    const bytes = Buffer.byteLength(JSON.stringify(receipt), 'utf8');
    if (bytes > MAX_RECEIPT_BYTES) err('RECEIPT_TOO_LARGE', `el recibo serializado supera ${MAX_RECEIPT_BYTES} bytes (recibidos: ${bytes})`);
  } catch { /* no serializable: lo reportan las demás reglas */ }
  checkUnknownFields(receipt, ['protocol', 'receipt_id', 'issued_at', 'initiator', 'counterparty', 'category', 'summary', 'public_disclosure', 'prev_receipt_hash', 'signatures'], '$');
  const expectedProtocol = expect === 'request' ? REQUEST_PROTOCOL : RECEIPT_PROTOCOL;
  if (receipt.protocol !== expectedProtocol) err('UNSUPPORTED_PROTOCOL', `protocol debe ser "${expectedProtocol}", recibido: ${JSON.stringify(receipt.protocol)}`);
  if (typeof receipt.receipt_id !== 'string' || !/^[A-Za-z0-9._:-]{8,128}$/.test(receipt.receipt_id)) err('RECEIPT_ID_INVALID', 'receipt_id debe ser un identificador de 8–128 caracteres [A-Za-z0-9._:-] (UUID v4 recomendado)');
  if (!isValidUtcDateTime(receipt.issued_at)) {
    err('ISSUED_AT_INVALID', `issued_at debe ser ISO-8601 UTC con Z: ${JSON.stringify(receipt.issued_at)}`);
  } else {
    const atMs = at === undefined ? Date.now() : at instanceof Date ? at.getTime() : Date.parse(at);
    if (!Number.isNaN(atMs) && Date.parse(receipt.issued_at) > atMs + PUBLISHED_FUTURE_TOLERANCE_MS) {
      err('ISSUED_IN_FUTURE', `issued_at (${receipt.issued_at}) está en el futuro (tolerancia ${PUBLISHED_FUTURE_TOLERANCE_MS / 60000} min)`);
    }
  }
  validateParty(receipt.initiator, 'initiator', { fingerprintMayBeNull: false }, err, checkUnknownFields);
  validateParty(receipt.counterparty, 'counterparty', { fingerprintMayBeNull: expect === 'request' }, err, checkUnknownFields);
  if (typeof receipt.category !== 'string' || !RECEIPT_CATEGORIES.includes(receipt.category)) {
    err('CATEGORY_INVALID', `category debe ser una de ${RECEIPT_CATEGORIES.join('|')}: ${JSON.stringify(receipt.category)}`);
  }
  if (!nonEmptyString(receipt.summary) || receipt.summary.length > MAX_SUMMARY_RECEIPT_CHARS) {
    err('SUMMARY_INVALID', `summary debe ser un string no vacío de hasta ${MAX_SUMMARY_RECEIPT_CHARS} caracteres`);
  }
  if (typeof receipt.public_disclosure !== 'boolean') err('PUBLIC_DISCLOSURE_INVALID', 'public_disclosure debe ser boolean (true = publicación pública voluntaria)');
  if (!(receipt.prev_receipt_hash === null || (typeof receipt.prev_receipt_hash === 'string' && SHA256_RE.test(receipt.prev_receipt_hash)))) {
    err('PREV_HASH_INVALID', 'prev_receipt_hash debe ser null o sha256:<64 hex>');
  }
  for (const f of findForbiddenControlChars(receipt)) {
    err('FORBIDDEN_CONTROL_CHARS', `${f.path} contiene caracteres prohibidos (anti prompt-injection)`);
  }
  for (const f of findPlaceholders(receipt)) {
    err('DRAFT_PLACEHOLDER', `placeholder sin confirmar en ${f.path}: "${f.value}"`);
  }
  for (const f of findSuspectedPii(receipt)) {
    warnings.push({ code: 'PII_SUSPECTED', message: `${f.path} podría contener ${f.kind}; el recibo puede publicarse (SPEC §12)` });
  }
  const sigs = isPlainObject(receipt.signatures) ? receipt.signatures : null;
  if (!sigs) {
    err('SIGNATURES_INVALID', 'signatures debe ser un objeto { initiator_sig, counterparty_sig }');
  } else {
    checkUnknownFields(sigs, ['initiator_sig', 'counterparty_sig'], 'signatures');
    const sigOk = (s) => typeof s === 'string' && /^[A-Za-z0-9_-]{80,100}$/.test(s);
    if (!sigOk(sigs.initiator_sig)) err('INITIATOR_SIG_INVALID', 'signatures.initiator_sig debe ser base64url de una firma Ed25519 (64 bytes)');
    if (expect === 'receipt') {
      if (!sigOk(sigs.counterparty_sig)) err('COUNTERPARTY_SIG_INVALID', 'signatures.counterparty_sig es obligatorio en un HandshakeReceipt (en la solicitud va null/ausente)');
    } else if (!(sigs.counterparty_sig === null || sigs.counterparty_sig === undefined)) {
      err('COUNTERPARTY_SIG_UNEXPECTED', 'una HandshakeRequest no lleva counterparty_sig (va null hasta la aceptación)');
    }
  }
  return { valid: errors.length === 0, errors, warnings };
}

/** Payload compacto para enlaces `#accept=<base64url>` (JSON UTF-8 sin padding). */
export function encodeAcceptPayload(request) {
  return Buffer.from(JSON.stringify(request), 'utf8').toString('base64url');
}

export function decodeAcceptPayload(payload) {
  if (typeof payload !== 'string' || payload.trim() === '') throw new Error('payload #accept vacío');
  let s = payload.trim();
  const marker = s.indexOf('#accept=');
  if (marker >= 0) s = s.slice(marker + '#accept='.length);
  else if (s.startsWith('#accept')) s = s.slice('#accept='.length);
  s = s.split('&')[0].split('#')[0];
  return JSON.parse(Buffer.from(s, 'base64url').toString('utf8'));
}

/**
 * Paso 1: crea una HandshakeRequest firmada por el iniciador.
 * params: { initiatorDomain, counterpartyDomain, counterpartyKeyFingerprint?,
 *   category, summary, publicDisclosure?, prevReceiptHash?, receiptId?, issuedAt? }
 * Devuelve { request, acceptPayload, acceptUrl }.
 */
export function createHandshakeRequest(params, privateKeyPem) {
  if (!isPlainObject(params)) throw new TypeError('createHandshakeRequest: params debe ser un objeto');
  const initiatorDomain = normalizeHost(params.initiatorDomain);
  const counterpartyDomain = normalizeHost(params.counterpartyDomain);
  if (!initiatorDomain || !HOSTNAME_RE.test(initiatorDomain)) throw new TypeError(`createHandshakeRequest: initiatorDomain inválido: ${JSON.stringify(params.initiatorDomain)}`);
  if (!counterpartyDomain || !HOSTNAME_RE.test(counterpartyDomain)) throw new TypeError(`createHandshakeRequest: counterpartyDomain inválido: ${JSON.stringify(params.counterpartyDomain)}`);
  const counterpartyKeyFingerprint = params.counterpartyKeyFingerprint ?? null;
  if (counterpartyKeyFingerprint !== null && !SHA256_RE.test(counterpartyKeyFingerprint)) throw new TypeError('createHandshakeRequest: counterpartyKeyFingerprint debe ser null o sha256:<64 hex>');
  const prevReceiptHash = params.prevReceiptHash ?? null;
  if (prevReceiptHash !== null && !SHA256_RE.test(prevReceiptHash)) throw new TypeError('createHandshakeRequest: prevReceiptHash debe ser null o sha256:<64 hex>');
  const request = {
    protocol: REQUEST_PROTOCOL,
    receipt_id: params.receiptId ?? randomUUID(),
    issued_at: params.issuedAt ?? `${new Date().toISOString().slice(0, 19)}Z`,
    initiator: { domain: initiatorDomain, key_fingerprint: params.initiatorKeyFingerprint ?? keyFingerprintFromPrivatePem(privateKeyPem) },
    counterparty: { domain: counterpartyDomain, key_fingerprint: counterpartyKeyFingerprint },
    category: params.category,
    summary: params.summary,
    public_disclosure: params.publicDisclosure ?? true,
    prev_receipt_hash: prevReceiptHash,
    signatures: { initiator_sig: null, counterparty_sig: null },
  };
  request.signatures.initiator_sig = signReceiptPayload(request, privateKeyPem);
  const check = validateReceiptStructure(request, { expect: 'request' });
  if (!check.valid) throw new TypeError(`createHandshakeRequest: solicitud inválida (${check.errors.map((e) => `${e.code}: ${e.message}`).join('; ')})`);
  const acceptPayload = encodeAcceptPayload(request);
  return { request, acceptPayload, acceptUrl: `#accept=${acceptPayload}` };
}

async function partyPublicKeyCandidates(domain, overrideB64Url, options) {
  if (typeof overrideB64Url === 'string' && overrideB64Url) return [overrideB64Url.replace(/^ed25519:/, '')];
  const txts = await resolveDnsTxts(`_b2b-hm.${domain}`, options);
  return txtPublicKeyCandidates(txts);
}

/**
 * Paso 2: verifica initiator_sig contra el DNS del iniciador y co-firma.
 * opciones: { dnsResolver, initiatorPublicKeyB64Url }.
 * La co-firma exige confirmación humana en la capa de aplicación (MCP/web):
 * esta función es la primitiva criptográfica; nunca se invoca sin ella.
 */
export async function acceptHandshakeRequest(request, counterpartyPrivateKeyPem, options = {}) {
  if (!isPlainObject(request)) throw new TypeError('acceptHandshakeRequest: la solicitud debe ser un objeto');
  const check = validateReceiptStructure(request, { expect: 'request' });
  if (!check.valid) throw new Error(`acceptHandshakeRequest: solicitud inválida (${check.errors.map((e) => `${e.code}: ${e.message}`).join('; ')})`);
  const candidates = await partyPublicKeyCandidates(request.initiator.domain, options.initiatorPublicKeyB64Url, options);
  if (candidates.length === 0) throw new Error(`acceptHandshakeRequest: sin llave pública DNS para el iniciador (${request.initiator.domain}); usa options.initiatorPublicKeyB64Url o un dnsResolver`);
  if (!candidates.some((pub) => verifyReceiptSignature(request, pub, request.signatures.initiator_sig))) {
    throw new Error('acceptHandshakeRequest: initiator_sig no verifica contra la llave DNS del iniciador (solicitud suplantada o manipulada)');
  }
  const receipt = clone(request);
  receipt.protocol = RECEIPT_PROTOCOL;
  receipt.counterparty = { domain: request.counterparty.domain, key_fingerprint: keyFingerprintFromPrivatePem(counterpartyPrivateKeyPem) };
  receipt.signatures = { initiator_sig: request.signatures.initiator_sig, counterparty_sig: signReceiptPayload(receipt, counterpartyPrivateKeyPem) };
  const finalCheck = validateReceiptStructure(receipt, { expect: 'receipt' });
  if (!finalCheck.valid) throw new Error(`acceptHandshakeRequest: recibo inválido tras co-firmar (${finalCheck.errors.map((e) => `${e.code}: ${e.message}`).join('; ')})`);
  return receipt;
}

/**
 * Verificación completa de un HandshakeReceipt (SPEC §12.2): estructura
 * (additionalProperties:false), ambas firmas contra DNS TXT de cada parte
 * (con rotación multi-TXT) y, si se entrega `chain`, la integridad de
 * prev_receipt_hash. opciones: { dnsResolver, publicKeys:{initiator,counterparty}, chain, at }.
 */
export async function verifyReceipt(receipt, options = {}) {
  const errors = [];
  const warnings = [];
  const err = (code, message) => errors.push({ code, message });
  const structure = validateReceiptStructure(receipt, { expect: 'receipt', at: options.at });
  errors.push(...structure.errors);
  warnings.push(...structure.warnings);
  if (!isPlainObject(receipt) || !isPlainObject(receipt.signatures)) return { valid: false, errors, warnings };
  if (receipt.protocol === REQUEST_PROTOCOL) err('RECEIPT_INCOMPLETE', 'esto es una HandshakeRequest (sin co-firma): aún no es un recibo verificable');
  const parties = [
    ['initiator', receipt.initiator, receipt.signatures.initiator_sig, options.publicKeys?.initiator],
    ['counterparty', receipt.counterparty, receipt.signatures.counterparty_sig, options.publicKeys?.counterparty],
  ];
  if (options.dns === false) {
    warnings.push({ code: 'DNS_NOT_VERIFIED', message: 'firmas NO verificadas contra DNS (identidad NO autenticada); esto solo valida estructura y cadena' });
  }
  for (const [name, party, sig, override] of options.dns === false ? [] : parties) {
    if (!isPlainObject(party) || typeof party.domain !== 'string') continue;
    let candidates = [];
    if (typeof override === 'string' && override) candidates = [override.replace(/^ed25519:/, '')];
    else {
      const txts = await resolveDnsTxts(`_b2b-hm.${party.domain}`, options);
      if (txts === null) { err('DNS_LOOKUP_FAILED', `no se pudo resolver _b2b-hm.${party.domain}`); continue; }
      candidates = txtPublicKeyCandidates(txts);
    }
    if (candidates.length === 0) { err('DNS_KEY_MISSING', `sin llave pública DNS para ${name} (_b2b-hm.${party.domain})`); continue; }
    if (typeof sig !== 'string') continue;
    const verifying = candidates.filter((pub) => verifyReceiptSignature(receipt, pub, sig));
    if (verifying.length === 0) { err(name === 'initiator' ? 'INITIATOR_SIG_INVALID' : 'COUNTERPARTY_SIG_INVALID', `signatures.${name}_sig no verifica contra ninguna llave DNS de ${party.domain}`); continue; }
    if (typeof party.key_fingerprint === 'string') {
      const fps = verifying.map((pub) => keyFingerprintFromPublicKeyB64Url(pub));
      if (!fps.includes(party.key_fingerprint)) err('FINGERPRINT_MISMATCH', `${name}.key_fingerprint no coincide con la llave DNS que verificó la firma de ${party.domain}`);
    }
  }
  if (Array.isArray(options.chain)) {
    if (receipt.prev_receipt_hash !== null && receipt.prev_receipt_hash !== undefined) {
      const hashes = options.chain.filter(isPlainObject).map((r) => { try { return computeReceiptHash(r); } catch { return null; } });
      if (!hashes.includes(receipt.prev_receipt_hash)) {
        err('CHAIN_PREV_NOT_FOUND', 'prev_receipt_hash no corresponde a ningún recibo de la cadena entregada (cadena rota)');
      }
    }
    const ids = options.chain.filter(isPlainObject).map((r) => r.receipt_id).filter((v) => typeof v === 'string');
    if (new Set(ids).size !== ids.length) err('CHAIN_DUPLICATE_ID', 'la cadena contiene receipt_id duplicados');
  }
  return { valid: errors.length === 0, errors, warnings };
}

/**
 * Métricas anti-Sybil sobre una lista publicada de recibos (SPEC §12.3).
 * Nunca se confía en declared_count: todo se re-verifica contra DNS.
 * unique_counterparties cuenta contrapartes distintas entre recibos
 * verificados con public_disclosure=true.
 */
export async function auditHandshakes(receipts, options = {}) {
  if (!Array.isArray(receipts)) throw new TypeError('auditHandshakes: receipts debe ser un arreglo');
  let verified = 0;
  let invalid = 0;
  const counterparties = new Set();
  for (const receipt of receipts) {
    const res = await verifyReceipt(receipt, options);
    if (res.valid) {
      verified += 1;
      if (receipt.public_disclosure === true) counterparties.add(receipt.counterparty.domain);
    } else {
      invalid += 1;
    }
  }
  return {
    total: receipts.length,
    verified_count: verified,
    invalid_count: invalid,
    unique_counterparties: [...counterparties].sort(),
    unique_counterparty_count: counterparties.size,
  };
}
