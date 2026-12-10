# Especificación B2B-HM/0.1 — B2B Handshake Manifest

Versión del protocolo: `B2B-HM/0.1` · Esquema: [`schema/b2b-handshake.schema.json`](schema/b2b-handshake.schema.json) · Implementación de referencia: [`tools/`](tools/)

## 1. Introducción

Un **manifiesto** es un documento JSON público, firmado, con el que una organización declara ante pares (humanos y agentes de IA):

1. **Quién es** (`identity`), anclado a un dominio bajo su control.
2. **Qué ofrece** (`capabilities`): máximo cinco capacidades, cada una respaldada por evidencia verificable.
3. **Qué busca** (`needs`).
4. **Bajo qué reglas acepta contacto** (`contact_policy`): tiempos de respuesta, intents permitidos y cadencia.
5. **Cómo se verifica** (`trust`): llave pública Ed25519 publicada también en DNS, hash del contenido y firma.

El objetivo es reducir incertidumbre y contacto no calificado entre empresas: un emisor receptor sabe *antes* de escribir qué se ofrece, qué se busca, si acepta ese tipo de mensaje y en cuánto tiempo debería responder.

### 1.1 Principios

- **Abierto y neutral:** sin servidor central, sin registro obligatorio, sin costo. La verificación es local y criptográfica.
- **Listas blancas:** el sistema premia la permanencia y la evidencia; no mantiene listas negras ni reputación opaca.
- **Estabilidad declarada:** las reglas duras (§5) hacen los compromisos públicos y auditables en el historial.

### 1.2 Terminología

- **Emisor:** organización que publica y firma su manifiesto.
- **Verificador:** cualquier parte que comprueba un manifiesto (humano o agente).
- **Capacidad:** oferta declarada con `id` estable, respaldada por `proofs`.
- **Snapshot:** copia inmutable de un manifiesto publicado, nombrada por su hash.

## 2. Modelo de datos

El manifiesto es un objeto JSON con `additionalProperties: false` en todos sus niveles. La definición campo a campo es el JSON Schema del repo; esta sección resume la semántica:

| Campo | Semántica |
|---|---|
| `protocol` | Constante `B2B-HM/0.1`. |
| `version` | Semver `X.Y.Z` del manifiesto del emisor (no del protocolo). Debe incrementarse en cada publicación. |
| `published_at` / `expires_at` | Instantes ISO-8601 **con zona explícita**. `expires_at − published_at = 90d` exactos (§5). |
| `identity` | `name`, `legal_name`, `domain` (hostname), `summary`, `location`, `timezone` (IANA), `languages[]`, `service_scope[]`. |
| `capabilities[]` | `id` (slug `[a-z0-9-]`), `title`, `description`, `proofs[]` (`{type, url}` HTTPS), `published_since` (`YYYY-MM-DD`). Máx. 5. |
| `needs[]` | `id` (slug), `status` (`open`/`closed`), `title`, `criteria`. Puede estar vacío. |
| `contact_channel` | `type: "web_form"`, `path` (y `close_path` opcional para confirmar cierre), rutas relativas al dominio del emisor. |
| `contact_policy.response_sla_hours` | Horas **hábiles** máximas de respuesta. Entero 1–72. |
| `contact_policy.business_hours` | Texto libre, p. ej. `Mon-Fri 09:00-18:00 America/Santiago`. |
| `contact_policy.allowed_intents` | Booleanos: `active_need_response`, `contextual_pitch`, `partnership_inquiry`, `newsletters_and_marketing`. |
| `contact_policy.cadence_limits` | `max_follow_ups`, `follow_up_delay_days`, `rejection_cooldown_days`. |
| `contact_policy.reciprocity_pact` | Compromiso en lenguaje natural que el emisor asume. |
| `governance` | Constantes del protocolo: `capability_lock_days: 30`, `relisting_cooldown_days: 180`. |
| `trust` | Ver §3. |

Un manifiesto con *placeholders* de borrador (textos como `[CONFIRMAR]` o `[GENERADO…]`) es **inválido por diseño**: ningún verificador debe aceptarlo. Esos marcadores existen solo en borradores locales no publicados. Al firmar, `sign.js` se niega si quedan placeholders de **contenido** fuera de `trust` (son datos por confirmar por el emisor); los placeholders de `trust.public_key`/`manifest_hash`/`signature` son los valores pre-firma esperados y la herramienta los reemplaza al firmar.

## 3. Criptografía

### 3.1 Canonización

El hash se calcula sobre la serialización canónica del manifiesto:

- Objetos: claves ordenadas lexicográficamente, recursivamente; sin espacios.
- Arreglos: orden preservado.
- Primitivos: tal como los serializa JSON (`JSON.stringify`).
- Codificación: UTF-8.

Ejemplo: `{"b":1,"a":2}` se canoniza a `{"a":2,"b":1}`. Dos documentos que solo difieren en el orden de claves producen el mismo hash.

### 3.2 `manifest_hash`

```
payload            = manifiesto con trust.manifest_hash = null y trust.signature = null
manifest_hash      = "sha256:" + hex( SHA-256( canonical(payload) ) )
```

Todo lo demás —incluidos `trust.public_key` y `trust.previous_hash`— forma parte del contenido hasheado. Cambiar cualquier byte del contenido (salvo hash/firma) invalida el `manifest_hash` resultante.

### 3.3 Firma

La firma es Ed25519 sobre el **hex ASCII en minúsculas** del `manifest_hash` (sin el prefijo `sha256:`):

```
signature = "ed25519:" + base64url( Ed25519Sign( private_key, ascii(hex) ) )
```

### 3.4 Llave pública y anclaje DNS

- `trust.public_key = "ed25519:" + base64url( DER SPKI de la llave pública )`.
- El emisor publica además un registro TXT en `_b2b-hm.<dominio>` con el valor exacto:

```
v=b2b-hm0.1; k=ed25519; p=<base64url SPKI DER>
```

(sin el prefijo `ed25519:` dentro del TXT). `tools/keygen.js` imprime este valor; quien lo carga en DNS es el emisor, porque solo el dueño del dominio puede hacerlo. El TXT demuestra control del dominio *además* de la llave: un manifiesto firmado con una llave que no aparece en el DNS del dominio declarado no es verificable.

### 3.5 Verificación (resumen)

Un verificador conforme debe: (1) recanonicalizar y recomputar el hash; (2) verificar la firma contra `trust.public_key`; (3) contrastar `trust.public_key` contra el TXT DNS cuando esté disponible; (4) aplicar las reglas duras de §5. `tools/validate.js` implementa los cuatro pasos.

## 4. Cadena e historial

Cada publicación nueva referencia a la anterior:

- `trust.previous_hash` = `manifest_hash` del manifiesto previo (o `null` en la primera publicación).
- Al publicar, el emisor deja en su sitio:
  - `/.well-known/b2b-handshake.json` — manifiesto vigente.
  - `/.well-known/b2b-history/<hash-hex>.json` — snapshot inmutable de cada publicación.
  - `/.well-known/b2b-changelog.json` — arreglo de entradas `{manifest_hash, previous_hash, published_at, capabilities:[ids]}` ordenadas por `published_at`.

Los snapshots del historial local de operación pueden incluir un campo extra **no publicado** `removed_capabilities: [{ "id": "...", "removed_at": "YYYY-MM-DD" }]` por snapshot; sirve para auditar el cooldown de §5.2 y no forma parte del manifiesto público ni de su hash.

## 5. Reglas duras

Un manifiesto es válido solo si cumple **todas** estas reglas. Los códigos corresponden a los errores de `tools/validate.js`.

### 5.1 Capacidades

- **R1 — Tope:** entre 1 y 5 capacidades. (`CAPABILITIES_MAX`, `CAPABILITIES_EMPTY`)
- **R2 — Evidencia:** cada capacidad declara ≥1 `proof` con URL `https://` válida. (`PROOF_MISSING`, `PROOF_NOT_HTTPS`)
- **R3 — Identidad estable:** `id` slug único y permanente por capacidad; `published_since` es la fecha de primera publicación de ese `id` y se preserva entre re-firmas aunque el contenido cambie después del lock. (`CAPABILITY_ID`, `CAPABILITY_SINCE_FUTURE`)

### 5.2 Estabilidad comercial

- **R4 — Lock 30d:** dentro de los 30 días desde `published_since` de una capacidad, una nueva publicación no puede **retirarla** (`LOCK_VIOLATION_REMOVED`) ni **alterar** su `title`, `description`, `proofs` o `published_since` (`LOCK_VIOLATION_CHANGED`), comparado contra el manifiesto previo entregado a la validación.
- **R5 — Cooldown 180d:** un `id` retirado solo puede re-publicarse con `published_since` ≥ `removed_at + 180d`, según el historial de remociones (§4). (`COOLDOWN_VIOLATION`)

### 5.3 Vigencia

- **R6 — TTL 90d:** `expires_at` es exactamente `published_at + 90 días` (comparación de instantes). Pasado `expires_at`, el manifiesto está **expirado** y no debe usarse hasta re-firmar. (`TTL_NOT_90D`, `EXPIRED`)
- **R7 — Gobernanza declarada:** `governance.capability_lock_days = 30` y `relisting_cooldown_days = 180` siempre. (`GOVERNANCE_LOCK`, `GOVERNANCE_COOLDOWN`)

### 5.4 Política de contacto

- **R8 — SLA máximo:** `response_sla_hours` entero entre 1 y 72 (horas hábiles según `business_hours`). (`SLA_INVALID`, `SLA_EXCEEDS_72`)

### 5.5 Integridad

- **R9 — Hash:** `trust.manifest_hash` coincide con el recomputado (§3.2). (`HASH_MISMATCH`)
- **R10 — Cadena:** `trust.previous_hash` referencia el `manifest_hash` previo cuando se valida contra historial. (`PREVIOUS_HASH_MISMATCH`)
- **R11 — Firma:** `trust.signature` verifica contra `trust.public_key` (§3.3) y, si se consulta DNS, la llave coincide con el TXT `_b2b-hm.<dominio>`. (`SIGNATURE_INVALID`, `DNS_MISMATCH`, `DNS_LOOKUP_FAILED`)

> Alcance honesto: R4/R5 solo son verificables contra el historial que el verificador tenga a mano (manifiesto previo y/o snapshots públicos del emisor). Un emisor que publica su historial completo (§4) hace estas reglas auditables por terceros; sin historial, rigen como compromiso declarado.

## 6. Publicación

Superficies públicas mínimas de un emisor conforme:

```text
https://<dominio>/.well-known/b2b-handshake.json
https://<dominio>/.well-known/b2b-changelog.json
https://<dominio>/.well-known/b2b-history/<hash-hex>.json
```

- El manifiesto vigente se sirve como `application/json`.
- Los snapshots de historial son inmutables: un hash dado nunca cambia de contenido.
- La página declarada en `contact_channel.path` (p. ej. `/b2b`) explica la oferta y la política en lenguaje humano; el manifiesto es su versión legible por máquinas. El formulario y su anti-spam son responsabilidad de cada sitio, fuera del alcance de este protocolo.

## 7. Herramientas de referencia

| Herramienta | Uso |
|---|---|
| `node tools/keygen.js <dominio> [--out-dir <dir>] [--force]` | Genera el par Ed25519 (privada 0600, fuera del repo) e imprime host y valor del TXT DNS. |
| `node tools/sign.js <manifiesto.json> --key <privada.pem> [--previous <prev.json>] [--out <salida>] [--history-dir <dir>]` | Fija `public_key`, encadena `previous_hash`, calcula hash y firma. Falla cerrado ante placeholders o reglas duras incumplidas. Con `--history-dir` guarda snapshot y actualiza el changelog hermano. |
| `node tools/validate.js <manifiesto.json> [--previous <prev.json>] [--history <historial.json>] [--dns] [--at <ISO>] [--json]` | Valida estructura y reglas duras; `--dns` contrasta el TXT; `--at` fija el instante de validación (tests/re-firmas). |

Códigos de salida: `0` válido · `1` inválido · `2` error de uso/lectura.

## 8. Rotación de llave

1. Genera el par nuevo (`keygen.js`) en la máquina custodia.
2. Actualiza el TXT `_b2b-hm.<dominio>` con la llave pública nueva (privilegia no dejar ventana sin TXT).
3. Publica un manifiesto nuevo (`version` incrementada, `previous_hash` encadenado al anterior) firmado con la llave nueva; conserva los snapshots históricos tal cual (verifican contra su llave y el TXT de su época vía historial).
4. Revoca/destruye la privada antigua según tu política de custodia; nunca la publiques «por transparencia»: transparencia aquí = historial público, no llaves privadas.

## 9. Seguridad y privacidad

- **Custodia:** la privada vive fuera de cualquier repo, con permisos restrictivos (0600) y respaldo cifrado offline. Quien la tenga firma como tu dominio.
- **El manifiesto es público:** no incluyas datos personales ni secretos; `contact_policy` y `identity` deben ser seguros de mostrar a cualquiera.
- **Verificación degradada:** si el TXT DNS no resuelve, el verificador puede aceptar firma+hash como evidencia débil y decirlo explícitamente; nunca debe presentar una verificación DNS fallida como exitosa.
- **Sin asesoría legal:** el protocolo ordena declaraciones y compromisos técnicos entre empresas; no certifica cumplimiento legal ni solvencia del emisor.

## 10. Agentes

Las skills del repo definen el comportamiento esperado de agentes de IA frente al protocolo:

- Nivel 1 — [`skills/b2b-hm-setup/SKILL.md`](skills/b2b-hm-setup/SKILL.md): entrevista breve → borrador de manifiesto + página `/b2b`, con la generación de llaves siempre en la terminal del emisor.
- Nivel 2 — [`skills/b2b-hm-agent-ops/SKILL.md`](skills/b2b-hm-agent-ops/SKILL.md): operación continua (re-firmas, cooldowns, Radar Local de pares) sin tocar jamás la llave privada.

## 11. Atestaciones de pares (`peer_attestations`)

Una entrada `{domain, manifest_hash, signature}` declara que el emisor *conoce y respalda* un manifiesto ajeno identificado por su hash. Es un gesto de lista blanca, no un requisito: no altera la validez del manifiesto huésped y su firma sigue las mismas reglas de codificación de §3.3 (sobre el `manifest_hash` atestado).
