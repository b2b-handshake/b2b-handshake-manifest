#!/usr/bin/env node
// Binario @b2b-handshake-manifest/mcp (stdio). La lógica MCP vive en ../server.js;
// el core del protocolo va vendorizado en ../lib/core.js (autocontenido).
import { startStdioServer } from '../server.js';

await startStdioServer();
