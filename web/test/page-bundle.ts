/**
 * Bundles test/entry.ts as the page bundles src/main.ts (same plugin, platform
 * browser), so the tests run @witnium/chain-verify through the browser shims rather
 * than Node's crypto.
 */
import { build } from 'esbuild';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { browserShims } from '../shims-plugin.mjs';

export type Page = typeof import('./entry.js');

export async function loadPage(): Promise<{ page: Page; code: string }> {
  const result = await build({
    entryPoints: [new URL('./entry.ts', import.meta.url).pathname],
    bundle: true,
    write: false,
    format: 'esm',
    platform: 'browser',
    target: 'es2022',
    plugins: [browserShims],
    logLevel: 'warning',
  });
  const code = result.outputFiles[0]!.text;
  const file = join(mkdtempSync(join(tmpdir(), 'verify-web-')), 'page.mjs');
  writeFileSync(file, code);
  return { page: (await import(pathToFileURL(file).href)) as Page, code };
}
