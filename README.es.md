# B2B Handshake Manifest (B2B-HM)

> **ES:** Manifiesto público firmado con el que una empresa declara qué ofrece, qué busca y bajo qué reglas acepta contacto B2B — para que humanos y agentes de IA se contacten de par a par con menos incertidumbre.
>
> **EN:** A signed public manifest where a company declares what it offers, what it needs, and under what rules it accepts B2B contact.

[English](README.md)

Estado: **v0.2**. Los manifiestos `B2B-HM/0.1` siguen siendo válidos; v0.2 suma la escalera de adopción Niveles 0/1/2, los recibos co-firmados y el servidor MCP `@b2b-handshake-manifest/mcp`. El formato de firma y las reglas duras ya son estables para adopción temprana.

## Principios

- **100% gratuito, abierto, descentralizado y neutral.** No es un producto comercial ni un embudo de ventas; no pertenece a ninguna empresa ni depende de un servidor central. Cualquiera puede adoptar, verificar o implementar el protocolo sin pedir permiso.
- **Cultura de listas blancas.** *«Olvidemos las listas negras, hagamos listas blancas.»* El manifiesto premia y da visibilidad a quienes hacen las cosas bien: oferta verificable, tiempos de respuesta declarados y compromisos de permanencia.
- **Menos ruido, mejores conversaciones.** Cada participante declara de antemano si acepta contexto, pitches o newsletters — y con qué cadencia. Los agentes de IA dejan de adivinar y las empresas dejan de recibir contacto no calificado.

## Qué es un manifiesto

Un archivo JSON público en `https://tu-empresa.com/.well-known/b2b-handshake.json`, firmado con Ed25519 y anclado a tu dominio mediante un registro DNS TXT. Contiene:

- **Identidad** verificable (`identity`): quién eres, bajo qué dominio operas.
- **Capacidades** (`capabilities`, máx. 5): qué ofreces, cada una con evidencia enlazable (`proofs`).
- **Necesidades** (`needs`): qué estás buscando activamente.
- **Política de contacto** (`contact_policy`): SLA de respuesta (≤72 h hábiles), horarios, intents permitidos y límites de cadencia.
- **Confianza** (`trust`): llave pública, hash SHA-256 del contenido, firma y cadena con el manifiesto anterior.

## Reglas duras

| Regla | Valor |
|---|---|
| Capacidades principales | máx. 5, cada una con ≥1 proof HTTPS |
| Permanencia mínima por capacidad nueva (lock) | 30 días |
| Cooldown tras retirar una capacidad | 180 días |
| Vigencia del manifiesto (TTL) | 90 días (re-firma trimestral) |
| SLA máximo de respuesta | 72 horas hábiles |
| Cadencia recomendada (no constante) | máx. 1 seguimiento cada 7 días; enfriamiento tras rechazo/cierre de 30 días |

Estas reglas no son sugerencias: `tools/validate.js` las exige y cualquier verificador puede comprobarlas contra el historial público (`/.well-known/b2b-changelog.json` y `/.well-known/b2b-history/<hash>.json`).

## Adopción en 2 niveles

### Nivel 1 — Publicar tu manifiesto (5 minutos)

Ver guía guiada en [`skills/b2b-hm-setup/SKILL.md`](skills/b2b-hm-setup/SKILL.md) (pensada para que un agente de IA la siga contigo):

```bash
# 1. Genera tu par de llaves Ed25519 (la privada queda local, 0600, fuera del repo)
node tools/keygen.js tu-empresa.com --out-dir ~/.b2b-hm/keys

# 2. Crea el TXT que imprime el comando en tu DNS:
#    Host: _b2b-hm.tu-empresa.com   Valor: v=b2b-hm0.1; k=ed25519; p=<llave pública>

# 3. Completa tu manifiesto como borrador (status: "draft"; examples/baitolab.json
#    es un caso real de referencia), valídalo y revisa el pre-vuelo de impacto:
node tools/validate.js tu-manifiesto.draft.json --draft
node tools/sign.js tu-manifiesto.draft.json --dry-run

# 4. Con tu confirmación explícita, promuévelo y fírmalo (draft → published):
node tools/sign.js tu-manifiesto.draft.json --key ~/.b2b-hm/keys/tu-empresa.com.private.pem --approve

# 5. Valida contra tu DNS y publica el resultado firmado en /.well-known/
node tools/validate.js b2b-handshake.json --dns
```

### Nivel 2 — Operación con agentes

Para operadores que ya publicaron: base local de historial, re-firmas trimestrales, libro de cooldowns y *Radar Local* de pares. Guía en [`skills/b2b-hm-agent-ops/SKILL.md`](skills/b2b-hm-agent-ops/SKILL.md). La especificación completa está en [`SPEC.md`](SPEC.md).

## Estructura del repo

```text
b2b-handshake-manifest/
├── README.md                       # Este archivo
├── SPEC.md                         # Especificación técnica B2B-HM/0.1
├── LICENSE                         # MIT
├── schema/
│   └── b2b-handshake.schema.json   # JSON Schema estricto (2020-12)
├── tools/
│   ├── lib/core.js                 # Canonización, hash, firma y reglas duras
│   ├── keygen.js                   # Genera par Ed25519 + línea DNS TXT
│   ├── sign.js                     # Firma, encadena previous_hash y guarda snapshot
│   └── validate.js                 # Validador de reglas duras (+ DNS opcional)
├── examples/
│   └── baitolab.json               # Caso cero: borrador draft de referencia (entrada de firma)
└── skills/
    ├── b2b-hm-setup/SKILL.md       # Nivel 1: entrevista de 5 min → manifiesto + /b2b
    └── b2b-hm-agent-ops/SKILL.md   # Nivel 2: operación, SLAs, cooldowns y Radar Local
```

## Seguridad

- La llave privada **nunca** entra a git, a un manifiesto ni a un chat. Quien la tenga puede firmar como tu dominio.
- El TXT DNS solo expone la llave *pública*: sirve para que cualquiera verifique tus manifiestos sin confiar en un intermediario.
- `sign.js` se niega a firmar borradores incompletos y manifiestos que no pasan las reglas duras (falla cerrado).

## Caso cero

`examples/baitolab.json` es el primer manifiesto real: el de [Baitolab](https://baitolab.cl), implementación de referencia del protocolo. Hoy vive como borrador `status: "draft"` (sin firma ni hash, relojes inactivos): se valida con `validate --draft`, se revisa con `sign --dry-run` y solo se sella con `sign --approve` tras la revisión final del emisor. Recién entonces su versión firmada se genera en `dist/.well-known/` (manifiesto vigente, `b2b-changelog.json` e historial por hash) para publicarla en el dominio, junto con la carga del TXT DNS `_b2b-hm`.

## v0.2 — escalera de adopción y recibos co-firmados

- **Niveles 0/1/2:** Nivel 0 solo descubrimiento (`<link rel="b2b-handshake">` o `<script type="application/b2b-handshake+json">`, sin DNS ni llaves), Nivel 1 estándar (`/.well-known/` + DNS TXT + Ed25519) y Nivel 2 híbrido (`manifest_url` en el TXT DNS para alojar el JSON fuera del CMS). Detalle en `SPEC.md` §12.1.
- **Recibos co-firmados:** flujo de 2 pasos `HandshakeRequest` → `HandshakeReceipt` (`tools/receipt-create.js`, `receipt-accept.js`, `receipt-verify.js`), publicación voluntaria en `/.well-known/b2b-handshakes.json` y rechazo neutral sin penalización. Ver `SPEC.md` §12.2.
- **MCP:** servidor `@b2b-handshake-manifest/mcp` en `packages/mcp-server` (llave privada aislada fuera del LLM, confirmación humana obligatoria al aceptar) y skills `b2b-prospector-agent` / `b2b-handshake-manager`.

## Licencia

MIT — ver [`LICENSE`](LICENSE). Úsalo, impleméntalo y publícalo libremente; si adoptas el protocolo, una atestación de par en tu manifiesto (`trust.peer_attestations`) es bienvenida, nunca obligatoria.

> Este protocolo describe un formato técnico y reglas de convivencia comercial. No constituye asesoría legal ni garantía sobre las empresas que lo adoptan: verifica siempre el manifiesto, su historial y la evidencia enlazada.
