---
name: b2b-hm-setup
description: Publica el primer B2B Handshake Manifest (B2B-HM/0.1) de una empresa en ~5 minutos: entrevista breve, borrador JSON válido contra el schema y página /b2b lista para publicar. Úsala cuando alguien quiera adoptar B2B-HM, crear su manifiesto o exponer /.well-known/b2b-handshake.json por primera vez.
---

# B2B-HM Nivel 1 — Setup en 5 minutos

Guía una entrevista corta y deja dos artefactos listos: el borrador `b2b-handshake.json` y la página pública del canal de contacto. La llave privada la genera **el emisor en su terminal**: nunca la pidas, la recibas por chat ni la escribas en archivos del repo.

## Principios operativos

- Pregunta de a una tanda corta (máx. 4 preguntas por mensaje) y confirma antes de avanzar.
- Si un dato no existe aún, márcalo `[CONFIRMAR]` en el borrador — `sign.js` y `validate.js` rechazan placeholders a propósito: un borrador jamás se presenta como firmado.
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
9. **Cadencia:** follow-ups máximos (default 1), días entre follow-ups (default 7), cooldown tras rechazo (default 90).
10. **Pacto de reciprocidad:** una frase que comprometa al emisor (qué promete responder y qué pide a cambio, p. ej. confirmar cierre con el link firmado).

## Construcción del borrador

1. Parte desde `examples/baitolab.json` o desde `schema/b2b-handshake.schema.json` como plantilla.
2. `governance` siempre `{ capability_lock_days: 30, relisting_cooldown_days: 180 }` — son constantes del protocolo, no negociables por emisor.
3. `published_at`/`expires_at`: instante actual con zona explícita y `expires_at` = exactamente +90 días. Al firmar de verdad se fijan estas fechas; en borrador pueden quedar las de la plantilla.
4. Deja en `trust` placeholders explícitos (`public_key`, `manifest_hash`, `signature` con texto `[GENERADO…]`, `previous_hash: null`, `peer_attestations: []`) hasta el paso de firma.
5. Auto-chequeo rápido con el humano: lee en voz alta capacidades, needs y SLA devueltos; corrige antes de seguir.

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
node tools/sign.js borrador.json --key ~/.b2b-hm/keys/<dominio>.private.pem \
  --out b2b-handshake.json --history-dir .well-known/b2b-history
node tools/validate.js b2b-handshake.json --dns
```

Si el DNS aún no propaga, valida sin `--dns`, deja la publicación en pausa y revalida al propagar. Publica los tres archivos de SPEC §6 (`b2b-handshake.json`, `b2b-changelog.json`, `b2b-history/<hash>.json`) y verifica con un fetch real que responden 200 JSON.

## Errores frecuentes

| Síntoma | Causa probable / acción |
|---|---|
| `DRAFT_PLACEHOLDER` | Quedan `[CONFIRMAR]`/`[GENERADO…]`: completa datos o genera la llave; no lo «arregles» a mano. |
| `PROOF_NOT_HTTPS` | Proof sin `https://` o URL no verificable: pide la URL real. |
| `CAPABILITIES_MAX` | Más de 5: quédense con las 5 principales; el resto puede ir a la página web, no al manifiesto. |
| `TTL_NOT_90D` | `expires_at` mal calculado: exactamente +90 días desde `published_at`. |
| `DNS_LOOKUP_FAILED` / `DNS_MISMATCH` | TXT no creado, mal copiado o aún no propagado: re-cargar y revalidar. |
| `SIGNATURE_INVALID` tras editar a mano | Editaste el JSON firmado: re-firma siempre con `sign.js`. |

## Entregable de la sesión

Borrador/manifiesto JSON completo, página `/b2b` especificada o publicada, TXT DNS cargado (o instrucción exacta pendiente) y validación `--dns` en verde. La llave privada queda en custodia del emisor: en tu resumen final menciona solo su ruta local, nunca su contenido.
