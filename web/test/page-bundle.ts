/**
 * Bundles test/entry.ts as the page bundles src/main.ts (platform browser, no
 * shims), so the tests run @witnium/chain-verify as the page does.
 */
import { build } from 'esbuild';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

export type Page = typeof import('./entry.js');

export async function loadPage(): Promise<{ page: Page; code: string }> {
  const result = await build({
    entryPoints: [new URL('./entry.ts', import.meta.url).pathname],
    bundle: true,
    write: false,
    format: 'esm',
    platform: 'browser',
    target: 'es2022',
    logLevel: 'warning',
  });
  const code = result.outputFiles[0]!.text;
  const file = join(mkdtempSync(join(tmpdir(), 'verify-web-')), 'page.mjs');
  writeFileSync(file, code);
  return { page: (await import(pathToFileURL(file).href)) as Page, code };
}
