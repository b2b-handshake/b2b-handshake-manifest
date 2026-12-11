// B2B-HM/0.1 — núcleo compartido (canonización, hash, firma y validación).
// Cero dependencias: solo node:crypto. Ver SPEC.md §3–§5 para las definiciones normativas.
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as cryptoSign,
  verify as cryptoVerify,
} from 'node:crypto';

export const PROTOCOL = 'B2B-HM/0.1';
export const DNS_TXT_VERSION = 'b2b-hm0.1';
export const MAX_CAPABILITIES = 5;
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
// Hardening v0.1.1 (SPEC §5.7): tamaño total, topes de strings y tolerancia de reloj
// para rechazar published_at en el futuro sin castigar desfases menores de reloj.
export const MAX_MANIFEST_BYTES = 64 * 1024;
export const MAX_LONG_STRING_CHARS = 1000;
export const MAX_SHORT_STRING_CHARS = 256;
export const MAX_IDENTITY_LIST_ITEMS = 20;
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

/** Serialización canónica: claves ordenadas recursivamente, sin espacios (SPEC §3.1). */
export function canonicalStringify(value) {
  if (value === null) return 'null';
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('canonical: número no finito');
    return JSON.stringify(value);
  }
  if (typeof value === 'string' || typeof value === 'boolean') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalStringify).join(',')}]`;
  if (isPlainObject(value)) {
    const parts = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`);
    return `{${parts.join(',')}}`;
  }
  throw new TypeError(`canonical: tipo no soportado ${typeof value}`);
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
  next.trust.public_key = `ed25519:${publicKeyB64UrlFromPrivatePem(privateKeyPem)}`;
  next.trust.manifest_hash = null;
  next.trust.signature = null;
  const hashHex = computeManifestHash(next);
  next.trust.manifest_hash = `sha256:${hashHex}`;
  next.trust.signature = `ed25519:${signManifestHashHex(hashHex, privateKeyPem)}`;
  return next;
}

export function buildDnsTxtValue(publicKeyB64Url) {
  return `v=${DNS_TXT_VERSION}; k=ed25519; p=${publicKeyB64Url}`;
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
      sameAs: Array.isArray(m.identity?.same_as) ? m.identity.same_as.filter((u) => typeof u === 'string') : [],
    },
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
  checkUnknownFields(manifest, ['protocol', 'status', 'version', 'published_at', 'expires_at', 'identity', 'capabilities', 'needs', 'standards', 'contact_channel', 'contact_policy', 'governance', 'trust'], '$');
  try {
    const bytes = Buffer.byteLength(JSON.stringify(manifest), 'utf8');
    if (bytes > MAX_MANIFEST_BYTES) {
      err('MANIFEST_TOO_LARGE', `el manifiesto serializado supera el máximo de ${MAX_MANIFEST_BYTES} bytes (recibidos: ${bytes})`);
    }
  } catch { /* valores no serializables: el resto de las reglas ya los reporta */ }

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

  if (manifest.protocol !== PROTOCOL) err('UNSUPPORTED_PROTOCOL', `protocol debe ser "${PROTOCOL}", recibido: ${JSON.stringify(manifest.protocol)}`);
  if (typeof manifest.version !== 'string' || !/^\d+\.\d+\.\d+$/.test(manifest.version)) {
    err('VERSION_INVALID', `version debe ser semver X.Y.Z, recibido: ${JSON.stringify(manifest.version)}`);
  }

  const identity = isPlainObject(manifest.identity) ? manifest.identity : {};
  checkUnknownFields(identity, ['name', 'legal_name', 'domain', 'summary', 'location', 'timezone', 'languages', 'service_scope', 'same_as'], 'identity');
  for (const field of ['name', 'legal_name', 'domain', 'summary', 'location', 'timezone']) {
    if (!nonEmptyString(identity[field])) err('IDENTITY_FIELD', `identity.${field} es obligatorio y no puede estar vacío`);
  }
  checkStringLength(identity.name, 'identity.name', MAX_SHORT_STRING_CHARS);
  checkStringLength(identity.legal_name, 'identity.legal_name', MAX_SHORT_STRING_CHARS);
  checkStringLength(identity.summary, 'identity.summary', MAX_LONG_STRING_CHARS);
  checkStringLength(identity.location, 'identity.location', MAX_SHORT_STRING_CHARS);
  checkStringLength(identity.timezone, 'identity.timezone', MAX_SHORT_STRING_CHARS);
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
      identity[field].forEach((item, idx) => checkStringLength(item, `identity.${field}[${idx}]`, MAX_SHORT_STRING_CHARS));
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
      if (typeof cap.id !== 'string' || !SLUG_RE.test(cap.id)) err('CAPABILITY_ID', `${at}.id debe ser slug [a-z0-9-]`);
      else if (seen.has(cap.id)) err('CAPABILITY_ID_DUPLICATE', `${at}.id duplicado: "${cap.id}"`);
      else seen.add(cap.id);
      if (!nonEmptyString(cap.title)) err('CAPABILITY_FIELD', `${at}.title es obligatorio`);
      checkStringLength(cap.title, `${at}.title`, MAX_SHORT_STRING_CHARS);
      if (!nonEmptyString(cap.description)) err('CAPABILITY_FIELD', `${at}.description es obligatoria`);
      checkStringLength(cap.description, `${at}.description`, MAX_LONG_STRING_CHARS);
      if (!Array.isArray(cap.proofs) || cap.proofs.length === 0) {
        err('PROOF_MISSING', `${at}.proofs exige al menos 1 enlace de evidencia verificable`);
      } else {
        cap.proofs.forEach((proof, j) => {
          if (isPlainObject(proof)) checkUnknownFields(proof, ['type', 'url'], `${at}.proofs[${j}]`);
          if (!isPlainObject(proof) || !nonEmptyString(proof.type)) err('PROOF_TYPE', `${at}.proofs[${j}].type es obligatorio`);
          else checkStringLength(proof.type, `${at}.proofs[${j}].type`, MAX_SHORT_STRING_CHARS);
          let url = null;
          try { url = new URL(proof?.url); } catch { url = null; }
          if (!url || url.protocol !== 'https:') err('PROOF_NOT_HTTPS', `${at}.proofs[${j}].url debe ser una URL https:// válida`);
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
    const seen = new Set();
    manifest.needs.forEach((need, i) => {
      const at = `needs[${i}]`;
      if (!isPlainObject(need)) return err('NEED_INVALID', `${at} debe ser un objeto`);
      checkUnknownFields(need, ['id', 'status', 'title', 'criteria'], at);
      if (typeof need.id !== 'string' || !SLUG_RE.test(need.id)) err('NEED_ID', `${at}.id debe ser slug [a-z0-9-]`);
      else if (seen.has(need.id)) err('NEED_ID_DUPLICATE', `${at}.id duplicado: "${need.id}"`);
      else seen.add(need.id);
      if (!NEED_STATUSES.includes(need.status)) err('NEED_STATUS', `${at}.status debe ser uno de ${NEED_STATUSES.join('/')}`);
      if (!nonEmptyString(need.title)) err('NEED_FIELD', `${at}.title es obligatorio`);
      checkStringLength(need.title, `${at}.title`, MAX_SHORT_STRING_CHARS);
      if (!nonEmptyString(need.criteria)) err('NEED_FIELD', `${at}.criteria es obligatorio`);
      checkStringLength(need.criteria, `${at}.criteria`, MAX_LONG_STRING_CHARS);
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
        if (typeof std.code !== 'string' || !STANDARD_CODE_RE.test(std.code)) {
          err('STANDARD_CODE', `${at}.code debe ser slug [a-z0-9-.] como "wcag-2.1-aa"`);
        }
        if (!STANDARD_CATEGORIES.includes(std.category)) {
          err('STANDARD_CATEGORY', `${at}.category debe ser uno de ${STANDARD_CATEGORIES.join('/')}`);
        }
        if (!nonEmptyString(std.title)) err('STANDARD_FIELD', `${at}.title es obligatorio`);
        checkStringLength(std.title, `${at}.title`, MAX_SHORT_STRING_CHARS);
        if (!nonEmptyString(std.scope)) err('STANDARD_FIELD', `${at}.scope es obligatorio`);
        checkStringLength(std.scope, `${at}.scope`, MAX_LONG_STRING_CHARS);
        if (!STANDARD_VERIFICATIONS.includes(std.verification)) {
          err('STANDARD_VERIFICATION', `${at}.verification debe ser "automated_web" o "public_record"`);
        }
        let url = null;
        try { url = new URL(std.evidence_url); } catch { url = null; }
        if (!url || url.protocol !== 'https:') err('STANDARD_EVIDENCE_URL', `${at}.evidence_url debe ser una URL https:// válida`);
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
  checkStringLength(policy.business_hours, 'contact_policy.business_hours', MAX_SHORT_STRING_CHARS);
  if (!nonEmptyString(policy.reciprocity_pact)) err('POLICY_FIELD', 'contact_policy.reciprocity_pact es obligatorio');
  checkStringLength(policy.reciprocity_pact, 'contact_policy.reciprocity_pact', MAX_LONG_STRING_CHARS);
  const intents = isPlainObject(policy.allowed_intents) ? policy.allowed_intents : {};
  checkUnknownFields(intents, ['active_need_response', 'contextual_pitch', 'partnership_inquiry', 'newsletters_and_marketing'], 'contact_policy.allowed_intents');
  for (const key of ['active_need_response', 'contextual_pitch', 'partnership_inquiry', 'newsletters_and_marketing']) {
    if (typeof intents[key] !== 'boolean') err('POLICY_INTENT', `contact_policy.allowed_intents.${key} debe ser boolean`);
  }
  const cadence = isPlainObject(policy.cadence_limits) ? policy.cadence_limits : {};
  checkUnknownFields(cadence, ['max_follow_ups', 'follow_up_delay_days', 'rejection_cooldown_days'], 'contact_policy.cadence_limits');
  for (const key of ['max_follow_ups', 'follow_up_delay_days', 'rejection_cooldown_days']) {
    if (!Number.isInteger(cadence[key]) || cadence[key] < 0) err('POLICY_CADENCE', `contact_policy.cadence_limits.${key} debe ser entero >= 0`);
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
  checkUnknownFields(trust, ['dns_verification_host', 'public_key', 'manifest_hash', 'previous_hash', 'signature', 'peer_attestations'], 'trust');
  // En draft, trust.manifest_hash / trust.signature / trust.public_key pueden ser null
  // (sin firma ni hash sellado todavía, SPEC §2.1): se omite toda la verificación
  // criptográfica y de formatos de trust. En published se exige todo, como siempre.
  let pubB64 = null;
  if (!draft) {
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

    const recomputed = computeManifestHash(manifest);
    if (hashOk && trust.manifest_hash !== `sha256:${recomputed}`) {
      err('HASH_MISMATCH', 'trust.manifest_hash no coincide con el SHA-256 canónico del contenido');
    }
    if (pubB64 && sigB64 && !verifyManifestHashHex(recomputed, pubB64, sigB64)) {
      err('SIGNATURE_INVALID', 'trust.signature no verifica contra trust.public_key sobre el manifest_hash');
    }
  }
  if (!Array.isArray(trust.peer_attestations)) err('PEER_ATTESTATIONS', 'trust.peer_attestations debe ser un arreglo (vacío si aún no tienes atestaciones)');
  else {
    trust.peer_attestations.forEach((entry, i) => {
      if (!isPlainObject(entry)) err('PEER_ATTESTATIONS', `trust.peer_attestations[${i}] debe ser un objeto`);
      else checkUnknownFields(entry, ['domain', 'manifest_hash', 'signature'], `trust.peer_attestations[${i}]`);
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
          const pick = (c) => canonicalStringify({ title: c.title, description: c.description, proofs: c.proofs, published_since: c.published_since });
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
        if (diffDays >= 0 && diffDays < RELISTING_COOLDOWN_DAYS) {
          err('COOLDOWN_VIOLATION', `capacidad "${cap.id}" re-publicada a los ${diffDays}d de su retiro (< ${RELISTING_COOLDOWN_DAYS}d de cooldown)`);
        }
      }
    }
  }

  const dnsRecords = !draft
    ? (Array.isArray(options.dnsTxts) && options.dnsTxts.length > 0
      ? options.dnsTxts.filter((r) => typeof r === 'string' && r.length > 0)
      : (typeof options.dnsTxt === 'string' && options.dnsTxt.length > 0 ? [options.dnsTxt] : []))
    : [];
  if (dnsRecords.length > 0) {
    // Rotación suave (SPEC §8): pueden coexistir K1 y K2; basta UN registro conforme.
    const parsed = dnsRecords.map((txt) => parseDnsTxtValue(txt));
    const candidates = parsed.filter((f) => f && (f.v === DNS_TXT_VERSION || String(f.v ?? '').startsWith('b2b-hm')));
    const matches = (f) => f && f.v === DNS_TXT_VERSION && f.k === 'ed25519' && f.p && (!pubB64 || f.p === pubB64);
    if (!candidates.some(matches)) {
      if (candidates.length === 0) {
        err('DNS_VERSION', `TXT DNS: se esperaba v=${DNS_TXT_VERSION}`);
      } else if (!candidates.some((f) => f.p)) {
        err('DNS_KEY_MISSING', 'TXT DNS sin parámetro p=<llave pública>');
      } else if (!candidates.some((f) => f.v === DNS_TXT_VERSION && f.k === 'ed25519')) {
        err('DNS_ALGO', 'TXT DNS: se esperaba k=ed25519');
      } else if (pubB64) {
        err('DNS_MISMATCH', 'ningún TXT DNS p= coincide con trust.public_key del manifiesto');
      }
    }
  }

  return { valid: errors.length === 0, errors, warnings };
}
