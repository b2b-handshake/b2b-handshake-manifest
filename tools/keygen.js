#!/usr/bin/env node
// B2B-HM/0.1 — genera un par Ed25519 local y la línea DNS TXT para verificarlo.
// La llave privada se escribe con permisos 0600 y NUNCA se imprime ni se versiona.
import { generateKeyPairSync } from 'node:crypto';
import { chmodSync, mkdirSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve, sep } from 'node:path';
import { buildDnsTxtValue, publicKeyB64UrlFromPublicPem } from './lib/core.js';

const HOSTNAME_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/i;
// Default fuera de cualquier repo (hardening v0.1.1): ~/.config/b2b-hm/keys
// (o $XDG_CONFIG_HOME/b2b-hm/keys). Un default ./keys dentro del CWD invitaba a
// commitear la llave privada por accidente en repos ajenos sin .gitignore.
const DEFAULT_OUT_DIR = join(process.env.XDG_CONFIG_HOME || join(homedir(), '.config'), 'b2b-hm', 'keys');

function usage() {
  console.error(`Uso: node tools/keygen.js <dominio> [--out-dir <dir>] [--force]

Genera el par Ed25519 de <dominio> y el registro DNS TXT de verificación.
  --out-dir  dónde guardar las llaves (default: ~/.config/b2b-hm/keys — fuera del repo;
             la privada queda 0600 y el directorio 0700)
  --force    sobrescribe una llave privada existente (pierdes la identidad anterior)`);
}

function isInsideDir(child, parent) {
  const c = resolve(child);
  const p = resolve(parent);
  return c === p || c.startsWith(p + sep);
}

const args = process.argv.slice(2);
let domain = null;
let outDir = DEFAULT_OUT_DIR;
let force = false;
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--help' || a === '-h') { usage(); process.exit(0); }
  else if (a === '--force') force = true;
  else if (a === '--out-dir') {
    if (!args[i + 1]) { console.error('--out-dir requiere un directorio'); process.exit(2); }
    outDir = args[++i];
  } else if (a.startsWith('--')) { console.error(`flag desconocido: ${a}`); usage(); process.exit(2); }
  else if (!domain) domain = a;
  else { console.error(`argumento inesperado: ${a}`); usage(); process.exit(2); }
}
if (!domain || !HOSTNAME_RE.test(domain)) {
  console.error(`dominio inválido o ausente: ${JSON.stringify(domain)}`);
  usage();
  process.exit(2);
}

if (isInsideDir(outDir, process.cwd())) {
  console.error(`⚠ advertencia: --out-dir "${outDir}" está dentro del directorio actual (${process.cwd()}).`);
  console.error('  La llave privada no debe versionarse jamás: si este directorio es un repo git,');
  console.error('  agrega el directorio de llaves a .gitignore (ideal: keys/ completo) o muévelas a ~/.config/b2b-hm/keys.');
}
mkdirSync(outDir, { recursive: true, mode: 0o700 });
try { chmodSync(outDir, 0o700); } catch { /* best effort fuera de POSIX */ }
const privatePath = join(outDir, `${domain}.private.pem`);
const publicPath = join(outDir, `${domain}.public.pem`);

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
const privatePem = privateKey.export({ format: 'pem', type: 'pkcs8' });
const publicPem = publicKey.export({ format: 'pem', type: 'spki' });

try {
  writeFileSync(privatePath, privatePem, { mode: 0o600, flag: force ? 'w' : 'wx' });
} catch (e) {
  if (e.code === 'EEXIST') {
    console.error(`ya existe una llave privada en ${privatePath}; usa --force solo si quieres reemplazar la identidad de ${domain}`);
    process.exit(1);
  }
  throw e;
}
try { chmodSync(privatePath, 0o600); } catch { /* best effort fuera de POSIX */ }
writeFileSync(publicPath, publicPem, { mode: 0o644 });

const txtValue = buildDnsTxtValue(publicKeyB64UrlFromPublicPem(publicPem));
console.log(`Llave privada (guárdala fuera del repo, permisos 0600): ${privatePath}`);
console.log(`Llave pública: ${publicPath}`);
console.log('');
console.log('Crea este registro DNS TXT en tu dominio:');
console.log(`  Host:  _b2b-hm.${domain}`);
console.log(`  Valor: ${txtValue}`);
console.log('');
console.log('La llave privada no se imprime y no debe entrar a git jamás: quien la tenga puede firmar manifiestos por tu dominio.');
