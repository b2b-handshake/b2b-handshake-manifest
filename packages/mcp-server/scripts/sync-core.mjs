#!/usr/bin/env node
// prepack: sincroniza lib/core.js (vendorizado) desde el core del monorepo.
// En el tarball publicado viaja la copia vendorizada; si se empaqueta fuera
// del monorepo (sin tools/lib/core.js), se conserva la copia existente.
import { copyFileSync, existsSync, mkdirSync } from 'node:fs';

const src = new URL('../../../tools/lib/core.js', import.meta.url);
const destDir = new URL('../lib/', import.meta.url);
const dest = new URL('../lib/core.js', import.meta.url);

if (!existsSync(src)) {
  console.warn('[prepack] tools/lib/core.js no encontrado junto al paquete; se conserva la copia vendorizada en lib/core.js');
  process.exit(0);
}
mkdirSync(destDir, { recursive: true });
copyFileSync(src, dest);
console.log('[prepack] lib/core.js sincronizado desde tools/lib/core.js');
