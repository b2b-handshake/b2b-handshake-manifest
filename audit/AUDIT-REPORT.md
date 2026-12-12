# Auditoría de seguridad y privacidad — B2B Handshake Manifest (B2B-HM/0.1, paquete v0.1.2)

- **Fecha:** 2026-12-11 · **Auditor:** Antigravity (agente IA) a pedido del founder · **Base:** `master@c1fe100`
- **Naturaleza:** revisión estática línea por línea + pruebas dinámicas ejecutables. **No es certificación formal ni asesoría legal**; la intención es que terceros puedan re-ejecutar las pruebas y llegar al mismo resultado.
- **Alcance:**
  1. Protocolo y herramientas: `SPEC.md`, `schema/`, `tools/lib/core.js`, `tools/{keygen,sign,validate}.js`, `test-vectors.json`, `skills/`.
  2. Implementación web de referencia de Baitolab (solo en el monorepo): Edge `notify-b2b-handshake`, `_shared/b2bGuards.ts`, migración `b2b_handshake_requests`.
- **Fuera de alcance:** infraestructura (Supabase/Cloudflare/DirectAdmin), sitio `b2b-handshake.github.io`, llave privada real y DNS de producción, revisión legal de la Ley 21.719.

## 1. Cómo replicar (≈10 s, cero dependencias, Node ≥ 20)

```bash
cd internal/b2b-handshake-manifest
npm run test:audit        # 39 casos: controles (deben pasar) + hallazgos (reportados como "todo")
npm run audit:evidence    # escribe audit/evidence/<fecha>.json con resultados + SHA-256 de lo auditado
node --test               # suite funcional previa (40) + auditoría
```

Cómo leer el resultado de `node --test`:

| Marca | Significado |
|---|---|
| `ok` | **Control** verificado, o riesgo **ACEPTADO** fijado por caracterización |
| `not ok … # TODO H-nn` | **Hallazgo abierto**: el test afirma el comportamiento *seguro* y hoy no se cumple. Cuando se corrija, pasa a `ok` solo (el runner lo reporta como `finding-closed`) |
| `not ok` sin TODO | Regresión de un control: **falla de seguridad** |

Quien quiera certificar de forma independiente: (1) clonar, (2) correr los comandos, (3) comparar los `sha256` de `audit/evidence/*.json` con los de su copia (si difieren, está auditando código distinto), (4) opcionalmente re-implementar el verificador con `test-vectors.json` (caso `H2` lo hace solo con `node:crypto`).

**Resultado de esta corrida (2026-12-11, Node 22.23.5):** 29 controles/aceptados pasan · 0 regresiones · 10 hallazgos abiertos.

## 2. Controles que funcionan (evidencia positiva)

| Caso | Propiedad verificada |
|---|---|
| A1–A2 | Cualquier alteración de un campo firmado ⇒ `HASH_MISMATCH` |
| A3 | Firma de otra llave ⇒ `SIGNATURE_INVALID` |
| A4 | Separación de dominio (`b2b-hm-v0.1:`): firmar el hex desnudo no verifica |
| A5–A6 | Canonización JCS independiente del orden de claves; surrogate solitario rechazado |
| A7 | Maleabilidad Ed25519 (`S+L`) rechazada |
| A8 | Llave pública no-Ed25519 (RSA) rechazada |
| B1–B3 | Anclaje DNS (`DNS_MISMATCH`, `DNS_KID_MISMATCH`), `ORIGIN_MISMATCH`, draft/legacy no publicables; el CLI declara explícitamente "identidad NO autenticada" sin `--dns` |
| C1–C4 | TTL 90d exacto, `published_at` futuro, expiración, `additionalProperties:false` en 10 niveles (+`__proto__`, sin contaminación de prototipo), topes de tamaño, rutas sin open-redirect |
| D1 | Invisibles/BiDi/ZW/C0-C1/Tags/surrogates bloqueados |
| E1 | Lock de 30 d efectivo |
| G1–G2 | `keygen`: privada `0600`, dir `0700`, nunca impresa, no sobrescribe sin `--force`; `sign` falla cerrado |
| H1–H2 | Cero dependencias, sin `postinstall`, sin llaves privadas versionadas; vectores verificables con un verificador independiente |
| W1 | Privacidad: RLS activo, sin policies ni grants a `anon/authenticated`, IP solo como HMAC |
| W2–W4 | Anti-backscatter (único destino = buzón propio), escape HTML, asunto con lista blanca, body ≤ 8 KB por streaming, rate-limit con `Retry-After` |

## 3. Hallazgos

Severidad estimada considerando que el protocolo se expondrá públicamente a terceros y agentes de IA.

| ID | Sev. | Hallazgo | Test | Remediación sugerida |
|---|---|---|---|---|
| **H-01** | Media (diseño) | La validación por defecto devuelve **exit 0** sin `--dns`: una firma local válida solo prueba consistencia, no identidad (cualquiera puede autofirmar). El aviso `DNS_NOT_VERIFIED` va en *warnings*; un agente que solo mira el código de salida lo ignora. Tampoco hay **revocación** de llave: un manifiesto firmado con llave comprometida sigue válido hasta 90 d si el verificador no consulta DNS, y el DNS sin DNSSEC depende del resolver. | B1 (control del aviso) | Exit code distinto (p. ej. `3`) o `--require-dns` por defecto en modo agente; documentar DNSSEC/DoH como recomendado; considerar TTL corto o lista de revocación en v0.2 |
| **H-02** | Media | **Cooldown de 180 d evadible**: re-publicar un `id` retirado con `published_since` *anterior* al retiro no dispara `COOLDOWN_VIOLATION` (la condición exige `diffDays >= 0`). `core.js` ~L912. | E2 | Rechazar si `published_since < removed_at + 180d` sin importar el signo |
| **H-03** | Media | **Lista negra R16 incompleta** (manifiesto y formulario): pasan `U+061C` (marca BiDi árabe), `U+00AD`, `U+2028/2029`, `U+180E`, `U+034F`, `U+3164/FFA0`, `U+FFF9`, Variation Selectors suplementarios `U+E0100–E01EF` (vector conocido de *ASCII smuggling*). El formulario además admite `\r`. | D2, W7 | Cambiar a lista blanca por categoría Unicode (rechazar `Cc, Cf, Zl, Zp, Cs, Co` salvo `\n`/`\t` donde aplique) + rangos de VS suplementarios |
| **H-04** | Baja | **`at` inválido = fail-open**: `validateManifest(m,{at:'basura'})` o `validate.js --at basura` desactiva `EXPIRED` y `PUBLISHED_IN_FUTURE` (el `NaN` se salta las comparaciones). | E4 | Error de uso (`exit 2`) / `AT_INVALID` |
| **H-05** | Baja-Media | **Sin monotonía ni frescura**: con `--previous` se acepta un sucesor con `version` menor y `published_at` anterior al previo. SPEC dice "debe incrementarse" pero no se exige. Facilita rollback a un estado antiguo pero aún vigente. | E3 | Exigir `version` y `published_at` estrictamente crecientes contra el previo |
| **H-06** | Baja | URLs con **credenciales embebidas** (`https://user:pass@host`) se aceptan en `proofs`, `standards`, `same_as`: un documento público y firmado podría filtrar secretos por error. | F2 | Rechazar `url.username/password` |
| **H-07** | Info (aceptado) | Texto *visible* con instrucciones para un LLM ("ignore previous instructions…") es válido; R16 solo cubre invisibles. Es inherente a campos de texto libre. | D3 | Documentar para consumidores: tratar todo campo como **dato no confiable**, nunca como instrucción; ya mitigado en forma/tamaño (R13/R14) |
| **H-08** | Media (privacidad) | El validador no detecta **datos personales** (email, teléfono, RUT) en campos de texto del manifiesto público, ni siquiera como warning, aunque SPEC §9 los prohíbe. | F3 | Warning `PII_SUSPECTED` (regex de email/teléfono/RUT) en `validate`/`sign --dry-run` |
| **H-09** | Media (privacidad) | **Sin retención** de `b2b_handshake_requests`: `message`, `signature` y `from_domain` (pueden contener datos personales de terceros) se conservan indefinidamente; la migración lo delega al operador. Relevante para Ley 21.719 (principios de finalidad/minimización). | W8 | Job de borrado/anonimización (90 d sugeridos), definirlo en la política de privacidad |
| **H-10** | Baja | `/b2b/close` acepta cualquier `REQ-ID` bien formado sin verificar que exista ni validar la firma: un tercero puede "cerrar" solicitudes ajenas (el ID es `req_AAAAMMDD_6hex`, enumerable). | W9 | Verificar existencia del `req_id` y, cuando se implemente RFC-0002, la firma |
| **H-11** | Baja | El HMAC de la IP usa la **`service_role` key** como secreto (reuso del secreto de máximo privilegio; rotarlo rompe la correlación). | W10 | Secreto dedicado `B2B_IP_HMAC_SECRET` |

### Riesgos aceptados / documentados (caracterizados para que no cambien sin aviso)

| Caso | Riesgo | Condición |
|---|---|---|
| F1 | El validador acepta `https://169.254.169.254/` y `localhost`: **SSRF** si un verificador descarga `proofs`/`same_as` | Mitigación obligatoria en el *verificador de red* (skill `agent-ops` ya la exige); considerar un helper `isFetchableUrl()` en `core.js` para que no cada implementador la reescriba |
| W5 | `cf-connecting-ip` es manipulable si el Edge es alcanzable sin pasar por Cloudflare ⇒ rate-limit por IP evadible | Restringir origen a CF o validar rango IP de CF |
| W6 | `fromDomain` no autenticado: un tercero puede consumir el cupo 3/día de un dominio ajeno | Se resuelve con RFC-0002 (verificación del remitente) |
| — | `published_since` de una capacidad nueva no es verificable en la primera publicación (puede declarar antigüedad falsa); solo el historial público lo hace auditable | Ya declarado en SPEC §5 "Alcance honesto" |

### Remediación v0.1.3 (2026-12-12, T-212 — cambios simples y retrocompatibles)

Cerrados e implementados (los tests pasaron de `TODO` a control permanente; corrida: **37 pass · 2 todo · 0 fail**, evidencia regenerada en `audit/evidence/2026-12-12.json`):

| ID | Corrección |
|---|---|
| H-02 | Cooldown 180d: se violan también los `published_since` anteriores al retiro (sin exigir `diffDays >= 0`). |
| H-03 | R16 por categoría Unicode (Cc/Cf/Zl/Zp/Cs/Co salvo `\n`/`\t`) + U+034F, fillers Hangul y VS suplementarios U+E0100–U+E01EF; el formulario `/b2b` rechaza además `\r` (W7). |
| H-04 | `at` inválido: `AT_INVALID` en la librería y exit 2 en `validate.js` (fail-closed). |
| H-06 | `URL_CREDENTIALS`: rechazadas credenciales embebidas en `proofs[]`, `standards[].evidence_url` e `identity.same_as`. |
| H-07 | Advertencia normativa de datos no confiables en SPEC §9 y skill `b2b-hm-agent-ops`. |
| H-08 | Warning no bloqueante `PII_SUSPECTED` (correo, teléfono +56, RUT) sin reproducir jamás el dato detectado. |
| H-09 | Migración `20261212120000`: purga diaria (pg_cron) de `b2b_handshake_requests` >90 días + cláusula en `/privacy-policy` §3. |
| H-11 + FN-02 | Secreto dedicado `B2B_IP_HMAC_SECRET` para el HMAC de IP (fallback local con warning) y rechazo de remitentes `baitolab.cl`/`.local`/`.localhost`/`.internal`/`.test`. |

Diferidos a v0.2 (siguen `TODO`): **H-05/E3** (monotonía de versión/`published_at`), **H-10/W9** (verificación de cierre `/b2b/close`) y el rediseño de contrato de **H-01/B1** (exit sin `--dns`; B1 queda como control del aviso `DNS_NOT_VERIFIED`). Retrocompatibilidad verificada: el manifiesto publicado y firmado (`dad6df0e…`) valida exit 0 con el código v0.1.3. **Pendiente de despliegue (requiere Go del founder):** configurar `B2B_IP_HMAC_SECRET` en Supabase, aplicar la migración de retención y desplegar el Edge nuevo; sin push/deploy en esta tarea.

## 4. Prioridad recomendada

1. **H-02, H-03, H-04** (cambios pequeños en `core.js`, cada uno con su test ya escrito): pasar el TODO a `ok` es el criterio de aceptación.
2. **H-09 + H-08**: retención y aviso de PII antes de la entrada en vigencia de la Ley 21.719 (15-oct-2027, según SSOT) y antes de recibir más tráfico real.
3. **H-01/H-05** a v0.2 (cambio de contrato: revocación, monotonía, exit codes).
4. Resto: oportunista.

## 5. Limitaciones de esta auditoría

- Revisión por un agente de IA: puede haber falsos negativos; por eso las pruebas son públicas y re-ejecutables, para que un humano o un tercero las amplíe.
- No se probó producción (DNS real, headers HTTP, WAF), ni fuzzing a gran escala, ni el JSON Schema público frente al local (divergencias ya declaradas en SPEC §5.7).
- Los tests de `W*` dependen de leer el código fuente del Edge (análisis estático) y de `b2bGuards.ts`; no ejecutan Deno ni Supabase.
- Esto no constituye certificación de cumplimiento de la Ley 21.719 ni asesoría legal.
