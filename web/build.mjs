// Builds dist/witnium-chain-verify.html: one self-contained page (script, styles and
// trust file inline) that verifies Chain verification packs offline but for the
// Ethereum RPC. Prints its SHA-256, which a release publishes beside it.
import { build } from 'esbuild';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { browserShims } from './shims-plugin.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
export const OUT = join(here, 'dist/witnium-chain-verify.html');

/** The page's HTML, built in memory. */
export async function buildPage() {
  // The package the page bundles must be this repository's root (web/package.json:
  // "file:.."), so the page and the npm package come from the same commit.
  const pkgPath = realpathSync(require.resolve('@witnium/chain-verify/package.json'));
  if (pkgPath !== realpathSync(join(here, '..', 'package.json')))
    throw new Error(`@witnium/chain-verify resolves to ${pkgPath}, not this repository's root`);
  const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));
  const repo = /^git\+(https:\/\/github\.com\/[\w.-]+\/[\w.-]+)\.git$/.exec(pkg.repository?.url ?? '')?.[1];
  if (!repo) throw new Error(`package.json repository.url is not a GitHub git+https URL: ${pkg.repository?.url}`);
  const trustSha256 = createHash('sha256')
    .update(
      readFileSync(require.resolve('@witnium/chain-verify/trust/witnium-trust.json')),
    )
    .digest('hex');
  const root = join(here, '..');
  const commit = execFileSync('git', ['rev-parse', '--short=12', 'HEAD'], {
    cwd: root,
    encoding: 'utf8',
  }).trim();
  const dirty =
    execFileSync('git', ['status', '--porcelain'], {
      cwd: root,
      encoding: 'utf8',
    }).trim() !== '';
  const result = await build({
    entryPoints: [join(here, 'src/main.ts')],
    bundle: true,
    write: false,
    format: 'iife',
    platform: 'browser',
    target: 'es2022',
    minify: true,
    legalComments: 'inline',
    plugins: [browserShims],
    define: {
      BUILD: JSON.stringify({
        name: pkg.name,
        version: pkg.version,
        release: `${repo}/releases/tag/v${pkg.version}`,
        sha256sums: `${repo}/releases/download/v${pkg.version}/SHA256SUMS`,
        trustSha256,
        commit: dirty ? `${commit} (uncommitted changes)` : commit,
      }),
    },
    logLevel: 'warning',
  });
  const js = result.outputFiles[0].text.replace(/<\/script/gi, '<\\/script');
  const template = readFileSync(join(here, 'src/index.html'), 'utf8');
  for (const marker of ['/*BUNDLE*/', "'SCRIPT_HASH'"]) {
    if (template.split(marker).length !== 2)
      throw new Error(`src/index.html must hold exactly one ${marker}`);
  }
  // The CSP allows exactly this script, so nothing injected into the page could run.
  const scriptHash = createHash('sha256').update(js).digest('base64');
  const html = template
    .replace("'SCRIPT_HASH'", () => `'sha256-${scriptHash}'`)
    .replace('/*BUNDLE*/', () => js);
  return {
    html,
    trustSha256,
    sha256: createHash('sha256').update(html).digest('hex'),
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const { html, sha256 } = await buildPage();
  mkdirSync(dirname(OUT), { recursive: true });
  writeFileSync(OUT, html);
  console.log(
    `${OUT}\n${(Buffer.byteLength(html) / 1024).toFixed(0)} KiB, SHA-256 ${sha256}`,
  );
}
