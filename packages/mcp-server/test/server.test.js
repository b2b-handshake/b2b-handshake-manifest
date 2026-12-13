// Smoke stdio del servidor MCP @b2b-handshake-manifest/mcp (T-216): initialize + tools/list.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

const SERVER = fileURLToPath(new URL('../bin/cli.js', import.meta.url));

test('mcp stdio: initialize responde serverInfo y tools/list declara las 4 tools', async () => {
  const proc = spawn(process.execPath, [SERVER], { env: { ...process.env }, stdio: ['pipe', 'pipe', 'inherit'] });
  const lines = [];
  let buffer = '';
  proc.stdout.on('data', (chunk) => {
    buffer += chunk.toString();
    let idx;
    while ((idx = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, idx).trim();
      buffer = buffer.slice(idx + 1);
      if (line) lines.push(JSON.parse(line));
    }
  });
  proc.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } })}\n`);
  proc.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' })}\n`);
  proc.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);
  proc.stdin.end();
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => { proc.kill(); reject(new Error('timeout stdio MCP')); }, 8000);
    proc.on('close', () => { clearTimeout(timer); resolve(); });
    proc.on('error', (e) => { clearTimeout(timer); reject(e); });
  });
  const init = lines.find((l) => l.id === 1);
  assert.equal(init.result.serverInfo.name, '@b2b-handshake-manifest/mcp');
  const list = lines.find((l) => l.id === 2);
  assert.deepEqual(list.result.tools.map((t) => t.name), [
    'verify_b2b_domain', 'check_prospect_fit', 'create_handshake_request', 'accept_handshake_request',
  ]);
  assert.ok(join(SERVER).endsWith('cli.js'));
});
