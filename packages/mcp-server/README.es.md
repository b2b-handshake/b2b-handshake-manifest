# @b2b-handshake-manifest/mcp

[English](README.md)

Servidor MCP ligero (stdio, JSON-RPC 2.0, cero dependencias) para operar el protocolo B2B-HM v0.2 desde cualquier cliente MCP (Claude, Cursor, OpenCode…): descubrimiento de dominios por la escalera Niveles 0/1/2, verificación criptográfica contra DNS TXT, fit de prospección contra `needs` declaradas y recibos co-firmados en dos pasos.

## Herramientas

| Tool | Qué hace |
|---|---|
| `verify_b2b_domain` | `discoverManifest` (Nivel 1 `/.well-known/` → Nivel 2 `manifest_url` en DNS → Nivel 0 `<link>`/`<script>` embebido), valida firma Ed25519 + DNS cuando aplica y audita `/.well-known/b2b-handshakes.json` con métricas anti-Sybil. |
| `check_prospect_fit` | Compara una oferta con las `needs` abiertas declaradas, respetando `allowed_intents` y `rejection_cooldown_days` (30d por defecto). |
| `create_handshake_request` | Crea y firma una `HandshakeRequest` (Paso 1) y devuelve el paquete listo para enviar (JSON + prompt para agente + enlace `#accept=`). |
| `accept_handshake_request` | Verifica la solicitud entrante contra el DNS del iniciador y la co-firma (Paso 2) **solo con `userConfirmed=true`** (guardarraíl anti prompt-injection: el host debe pedir confirmación humana explícita en su UI). Sin confirmación devuelve una vista previa y no firma. |

## Seguridad operativa

- La llave privada se lee **solo** desde `$B2B_HM_PRIVATE_KEY_PATH` en el proceso del servidor. Nunca se devuelve en respuestas ni entra al contexto/prompt del LLM.
- `$B2B_HM_DOMAIN` declara el dominio emisor propio.
- Co-firmar es un acto público de reputación: `accept_handshake_request` sin confirmación humana no produce firma alguna.
- Todo manifiesto/recibo remoto se trata como dato no confiable (untrusted input): la firma prueba integridad y control del dominio, no benignidad semántica.

## Configuración (ejemplo)

```json
{
  "mcpServers": {
    "b2b-handshake": {
      "command": "node",
      "args": ["packages/mcp-server/server.js"],
      "env": {
        "B2B_HM_DOMAIN": "tuempresa.com",
        "B2B_HM_PRIVATE_KEY_PATH": "/home/usuario/.config/b2b-hm/keys/tuempresa.com.private.pem"
      }
    }
  }
}
```

## Publicación en directorios

Listo para publicar en npm y directorios MCP: paquete autocontenido sin dependencias (core vendorizado en `lib/core.js`, sincronizado por `scripts/sync-core.mjs` en `prepack`), binario `b2b-handshake-mcp`, `smithery.yaml` incluido y workflow de publicación con tag `mcp-v*` o despacho manual con confirmación `PUBLISH-MCP` (`.github/workflows/publish-mcp.yml` en la raíz del monorepo). MCP Registry (oficial): `io.github.b2b-handshake/b2b-handshake-mcp` — https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.b2b-handshake/b2b-handshake-mcp
Listado en Glama: https://glama.ai/mcp/servers/b2b-handshake/b2b-handshake-manifest

Directorios: Smithery (usa `smithery.yaml`), Glama y `modelcontextprotocol/servers`.


## Instalación rápida con npx

Sin clonar nada, cualquier cliente MCP puede lanzar el servidor con `npx -y @b2b-handshake-manifest/mcp`. `B2B_HM_PRIVATE_KEY_PATH` es **opcional**: solo lo necesitan las tools `create_handshake_request` / `accept_handshake_request`; `verify_b2b_domain` y `check_prospect_fit` funcionan sin llave.

### Claude Desktop (`claude_desktop_config.json`; macOS: `~/Library/Application Support/Claude/`, Windows: `%APPDATA%\Claude\`)

```json
{
  "mcpServers": {
    "b2b-handshake": {
      "command": "npx",
      "args": ["-y", "@b2b-handshake-manifest/mcp"],
      "env": {
        "B2B_HM_DOMAIN": "tuempresa.com",
        "B2B_HM_PRIVATE_KEY_PATH": "/ruta/absoluta/a/tuempresa.com.private.pem"
      }
    }
  }
}
```

### Cursor (`~/.cursor/mcp.json` global o `.cursor/mcp.json` en el proyecto)

```json
{
  "mcpServers": {
    "b2b-handshake": {
      "command": "npx",
      "args": ["-y", "@b2b-handshake-manifest/mcp"],
      "env": {
        "B2B_HM_DOMAIN": "tuempresa.com",
        "B2B_HM_PRIVATE_KEY_PATH": "/ruta/absoluta/a/tuempresa.com.private.pem"
      }
    }
  }
}
```

### OpenCode (`opencode.json` en el proyecto o `~/.config/opencode/opencode.json`)

```json
{
  "$schema": "https://opencode.ai/config.schema.json",
  "mcp": {
    "b2b-handshake": {
      "type": "local",
      "command": ["npx", "-y", "@b2b-handshake-manifest/mcp"],
      "environment": {
        "B2B_HM_DOMAIN": "tuempresa.com",
        "B2B_HM_PRIVATE_KEY_PATH": "/ruta/absoluta/a/tuempresa.com.private.pem"
      },
      "enabled": true
    }
  }
}
```

### Windsurf (`~/.codeium/windsurf/mcp_config.json`)

```json
{
  "mcpServers": {
    "b2b-handshake": {
      "command": "npx",
      "args": ["-y", "@b2b-handshake-manifest/mcp"],
      "env": {
        "B2B_HM_DOMAIN": "tuempresa.com",
        "B2B_HM_PRIVATE_KEY_PATH": "/ruta/absoluta/a/tuempresa.com.private.pem"
      }
    }
  }
}
```

## Licencia

MIT — ver `LICENSE` en la raíz del repo del manifiesto.
