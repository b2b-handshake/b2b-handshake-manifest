---
name: b2b-hm-setup
description: Publica el primer B2B Handshake Manifest (B2B-HM/0.1) de una empresa en ~5 minutos: entrevista breve, borrador JSON válido contra el schema y página /b2b lista para publicar. Úsala cuando alguien quiera adoptar B2B-HM, crear su manifiesto o exponer /.well-known/b2b-handshake.json por primera vez.
---

# B2B-HM Nivel 1 — Setup en 5 minutos

Guía una entrevista corta y deja dos artefactos listos: el borrador `b2b-handshake.draft.json` (`status: "draft"`, sin firma ni hash, jamás publicable) y la página pública del canal de contacto. La llave privada la genera **el emisor en su terminal**: nunca la pidas, la recibas por chat ni la escribas en archivos del repo.

## Principios operativos

- Pregunta de a una tanda corta (máx. 4 preguntas por mensaje) y confirma antes de avanzar.
- Si un dato no existe aún, márcalo `[CONFIRMAR]` en el borrador — `validate.js --draft` lo reporta como warning de pre-vuelo, pero `validate.js` estricto lo rechaza (`DRAFT_PLACEHOLDER`) y `sign.js --approve` no firma contenido con placeholders: un borrador jamás se presenta como firmado.
- Toda URL de evidencia debe ser `https://` real y verificable. Si el emisor no tiene una página para una capacidad, pídele crearla o enlazar donde sí se pueda comprobar; no inventes enlaces.

## Entrevista (10 preguntas, ~5 min)

1. **Dominio** que firmará el manifiesto (el que controla en DNS). De ahí salen `_b2b-hm.<dominio>` y `trust.dns_verification_host`.
2. **Nombre comercial y razón social** (`identity.name`, `identity.legal_name`) + resumen de una línea.
3. **Ubicación, zona horaria, idiomas y alcance de servicio** (`location`, `timezone` IANA, `languages`, `service_scope`).
4. **Capacidades (máx. 5):** por cada una — título en lenguaje del cliente, descripción de 1–2 frases y **1+ proof** (URL pública que la respalde: página de producto, caso, repo…). Asigna un `id` slug estable y anota hoy como `published_since` si es publicación nueva.
5. **Necesidades abiertas** (si hay): título, criterio de calificación y `status: open`. Si no hay, `needs: []`.
6. **Canal de contacto:** ruta del formulario (default `/b2b`) y ruta de confirmación de cierre (default `/b2b/close`).
7. **SLA de respuesta** en horas hábiles (1–72; sugiere 24) y **horario hábil** con zona.
8. **Intents permitidos:** respuesta a necesidad activa, pitch contextual, consultas de alianza, newsletters/marketing (default: todo sí, newsletters no).
9. **Cadencia (recomendación oficial T-214):** follow-ups máximos (default 1), días entre follow-ups de una conversación abierta (default 7) y enfriamiento tras rechazo/cierre (default **30**). No confundirlos: los 7d separan seguimientos; los 30d bloquean re-iniciar contacto tras un rechazo confirmado por el `close_path`.
10. **Pacto de reciprocidad:** una frase que comprometa al emisor (qué promete responder y qué pide a cambio, p. ej. confirmar cierre con el link firmado).

## Construcción del borrador

1. Parte desde `examples/baitolab.json` o desde `schema/b2b-handshake.schema.json` como plantilla.
2. `governance` siempre `{ capability_lock_days: 30, relisting_cooldown_days: 180 }` — son constantes del protocolo, no negociables por emisor.
3. `status: "draft"` desde el primer archivo (`b2b-handshake.draft.json`). `published_at`/`expires_at` pueden quedar `null` o con los valores de la plantilla: los relojes de 30d/90d/180d no corren en draft y al firmar se fijan de verdad.
4. Deja en `trust` los valores pre-firma en `null` (`public_key`, `manifest_hash`, `signature`), con `previous_hash: null` y `peer_attestations: []`, hasta el paso de firma.
5. Auto-chequeo rápido con el humano: lee en voz alta capacidades, needs y SLA devueltos; corrige antes de seguir. Valida el borrador con `node tools/validate.js b2b-handshake.draft.json --draft` (warnings de pre-vuelo: placeholders, `standards` vacío, proofs a la raíz) y muéstrale el impacto con `node tools/sign.js b2b-handshake.draft.json --dry-run` antes de cualquier firma.

## Página `/b2b` (canal humano)

La página espeja el manifiesto en lenguaje natural. Checklist mínimo:

- [ ] Qué ofrecen (las mismas capacidades, con los mismos enlaces de evidencia).
- [ ] Qué buscan hoy (mismas `needs` abiertas, con criterios).
- [ ] Política de contacto visible: SLA en horas hábiles, horario, tipos de mensaje bienvenidos y cadencia.
- [ ] Formulario corto (empresa, contacto, intención, mensaje) + confirmación de cierre enlazada desde la respuesta del emisor.
- [ ] Enlace discreto al manifiesto crudo `/.well-known/b2b-handshake.json` («versión legible por agentes»).

## Llave y DNS (en la terminal del emisor)

```bash
node tools/keygen.js <dominio> --out-dir ~/.b2b-hm/keys
# → crea el TXT exacto en el panel DNS del dominio:
#   Host: _b2b-hm.<dominio> · Valor: v=b2b-hm0.1; k=ed25519; p=<pública>
```

El emisor pega aquí **solo la línea pública del TXT** para que la contrastes. Si comparte la privada por error: le pides rotarla de inmediato (SPEC §8) y no la copias a ningún archivo.

## Firma y publicación

```bash
# Pre-vuelo (sin llave, sin escribir nada): revisa el resumen con el humano
node tools/sign.js b2b-handshake.draft.json --dry-run
# Solo tras su confirmación explícita:
node tools/sign.js b2b-handshake.draft.json --key ~/.b2b-hm/keys/<dominio>.private.pem \
  --approve --out b2b-handshake.json --history-dir .well-known/b2b-history
node tools/validate.js b2b-handshake.json --dns
```

Sin `--approve`, `sign.js` sobre un draft aborta mostrando el pre-vuelo y no firma nada. Al promover sin `--out`, la publicación queda en el hermano `b2b-handshake.json` y la fuente `.draft.json` intacta para seguir iterando.

Si el DNS aún no propaga, valida sin `--dns`, deja la publicación en pausa y revalida al propagar. Publica los tres archivos de SPEC §6 (`b2b-handshake.json`, `b2b-changelog.json`, `b2b-history/<hash>.json`) y verifica con un fetch real que responden 200 JSON.

## Errores frecuentes

| Síntoma | Causa probable / acción |
|---|---|
| `DRAFT_NOT_PUBLISHED` | Validaste en estricto un archivo `status: "draft"`: es un borrador, no publicable. Valídalo con `--draft`, revísalo con `sign --dry-run` y fírmalo solo con `--approve` confirmado. |
| `DRAFT_PLACEHOLDER` | Quedan `[CONFIRMAR]`/`[GENERADO…]` de contenido: completa los datos; no lo «arregles» a mano firmando. En `--draft` es solo warning hasta resolverlo. |
| `PROOF_NOT_HTTPS` | Proof sin `https://` o URL no verificable: pide la URL real. |
| `CAPABILITIES_MAX` | Más de 5: quédense con las 5 principales; el resto puede ir a la página web, no al manifiesto. |
| `TTL_NOT_90D` | `expires_at` mal calculado: exactamente +90 días desde `published_at`. |
| `DNS_LOOKUP_FAILED` / `DNS_MISMATCH` | TXT no creado, mal copiado o aún no propagado: re-cargar y revalidar. |
| `SIGNATURE_INVALID` tras editar a mano | Editaste el JSON firmado: re-firma siempre con `sign.js`. |

## Entregable de la sesión

Borrador `draft` completo validado con `--draft` (o manifiesto `published` firmado tras `--approve` confirmado), pre-vuelo `--dry-run` revisado con el humano, página `/b2b` especificada o publicada, TXT DNS cargado (o instrucción exacta pendiente) y validación `--dns` en verde. La llave privada queda en custodia del emisor: en tu resumen final menciona solo su ruta local, nunca su contenido.
