// Builds @witnium/chain-verify for npm.
//
// JavaScript: esbuild bundles the two entry points, dist/index.js (the
// library) and dist/cli.js (witnium-chain-verify), with ethers inside them.
// ethers 6 pins `ws`, and consumers would install that `ws` (and its
// advisories) although the verifier never opens a WebSocket; bundled,
// ethers is not a dependency and its unused WebSocket provider is
// tree-shaken out. ajv stays an ordinary dependency.
// Types: tsc emits declarations only (tsconfig.build.json), with the
// @internal ethers ABI coders stripped, so no published type names ethers.
//
// From 2.0.0 the library is plain JavaScript that runs unchanged in a
// browser: Ed25519 is @noble/curves, SHA-256 @noble/hashes, and the bundles
// take ethers' and @noble/hashes' browser implementations. dist/index.js
// requires nothing but ajv, and dist/cli.js nothing but ajv and fs.
//
// The build fails if a bundle requires anything else, or if a declaration
// file imports ethers.
import { build } from 'esbuild';
import { execFileSync } from 'node:child_process';
import { readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const root = new URL('..', import.meta.url).pathname;
const dist = join(root, 'dist');
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const ethersBrowser = JSON.parse(readFileSync(join(root, 'node_modules', 'ethers', 'package.json'), 'utf8')).browser;

rmSync(dist, { recursive: true, force: true });
execFileSync('npx', ['tsc', '-p', 'tsconfig.build.json'], { cwd: root, stdio: 'inherit' });

const result = await build({
  entryPoints: [join(root, 'src/index.ts'), join(root, 'src/cli.ts')],
  outdir: dist,
  bundle: true,
  platform: 'node',
  format: 'cjs',
  target: 'node20',
  sourcemap: true,
  sourcesContent: false,
  external: Object.keys(pkg.dependencies),
  // ethers' ES module build, so esbuild can drop what the verifier doesn't use.
  mainFields: ['module', 'main'],
  // The verifier never opens a WebSocket. Whatever still names `ws` gets a
  // stub that throws, so no `ws` code ships (not merely hidden from audits).
  plugins: [
    {
      name: 'no-ws-browser-crypto',
      setup(b) {
        // @noble/hashes' own browser module (globalThis.crypto, for random
        // bytes the verifier never asks for) instead of its Node one, which
        // requires node:crypto.
        b.onResolve({ filter: /^@noble\/hashes\/crypto$/ }, async (args) => {
          if (args.pluginData === 'noble-browser') return undefined;
          const r = await b.resolve(args.path, { kind: args.kind, resolveDir: args.resolveDir, pluginData: 'noble-browser' });
          if (r.errors.length > 0) return undefined;
          return { path: r.path.replace(/cryptoNode\.js$/, 'crypto.js') };
        });
        b.onResolve({ filter: /^ws$/ }, () => ({ path: 'ws', namespace: 'no-ws' }));
        // ethers' own browser implementations (its package.json "browser" map):
        // pure JavaScript (@noble/hashes for SHA-2, fetch, Uint8Array base64),
        // so the bundle needs no Node `crypto` or Buffer from ethers. In Node
        // they behave the same; a browser build of the verifier (web/ and
        // Witnium Vault's page) gets the code its own bundler picked with 1.4.1.
        b.onResolve({ filter: /^\.\.?\// }, async (args) => {
          if (!args.importer.includes(`${join('node_modules', 'ethers')}/`) || args.pluginData === 'ethers-browser') return undefined;
          const r = await b.resolve(args.path, { kind: args.kind, resolveDir: args.resolveDir, pluginData: 'ethers-browser' });
          if (r.errors.length > 0) return undefined;
          const key = './' + r.path.slice(r.path.indexOf(`${join('node_modules', 'ethers')}/`) + 'node_modules/ethers/'.length);
          const mapped = ethersBrowser[key];
          return { path: mapped ? join(root, 'node_modules', 'ethers', mapped) : r.path, sideEffects: r.sideEffects };
        });
        b.onLoad({ filter: /.*/, namespace: 'no-ws' }, () => ({
          contents: "throw new Error('@witnium/chain-verify does not support WebSocket providers');",
          loader: 'js',
        }));
      },
    },
  ],
  legalComments: 'eof',
  metafile: true,
  logLevel: 'warning',
});

// The licenses of every package whose code is in dist (ethers and its own
// dependencies), shipped as dist/THIRD_PARTY_LICENSES.txt.
const bundled = new Set();
for (const output of Object.values(result.metafile.outputs)) {
  for (const [input, { bytesInOutput }] of Object.entries(output.inputs)) {
    const m = /node_modules\/((?:@[^/]+\/)?[^/]+)\//.exec(input);
    if (m && bytesInOutput > 0) bundled.add(m[1]);
  }
}
const notices = [];
for (const name of [...bundled].sort()) {
  const dir = join(root, 'node_modules', name);
  const license = readdirSync(dir).find((f) => /^licen[cs]e/i.test(f));
  if (!license) {
    console.error(`build check failed: bundled package ${name} has no license file`);
    process.exit(1);
  }
  const meta = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));
  notices.push(`${name}@${meta.version} (${meta.license})\n\n${readFileSync(join(dir, license), 'utf8').trim()}\n`);
}
writeFileSync(join(dist, 'THIRD_PARTY_LICENSES.txt'), notices.join('\n' + '-'.repeat(72) + '\n\n'));

const problems = [];
const allowed = { 'index.js': ['ajv'], 'cli.js': ['ajv', 'fs'] };
for (const [f, modules] of Object.entries(allowed)) {
  const js = readFileSync(join(dist, f), 'utf8');
  const required = [...new Set([...js.matchAll(/\brequire\(["']([^"']+)["']\)/g)].map((m) => m[1]))];
  const extra = required.filter((m) => !modules.includes(m));
  if (extra.length > 0) problems.push(`${f} requires ${extra.join(', ')} (allowed: ${modules.join(', ')})`);
}
for (const f of readdirSync(dist).filter((n) => n.endsWith('.d.ts'))) {
  if (/from ['"]ethers['"]/.test(readFileSync(join(dist, f), 'utf8'))) problems.push(`${f} imports ethers`);
}
// The published declarations must compile on their own, without skipLibCheck.
try {
  execFileSync('npx', ['tsc', '--noEmit', '--strict', '--skipLibCheck', 'false', '--types', 'node', join(dist, 'index.d.ts')], { cwd: root, stdio: 'pipe' });
} catch (e) {
  problems.push(`dist/index.d.ts does not compile: ${e.stdout}`);
}
for (const f of ['index.js', 'cli.js']) {
  const js = readFileSync(join(dist, f), 'utf8');
  const sources = JSON.parse(readFileSync(join(dist, `${f}.map`), 'utf8')).sources.filter((x) => x.includes('node_modules/ethers/'));
  if (sources.some((x) => /\/crypto\/crypto\.(js|ts)$|\/utils\/base64\.(js|ts)$|\/utils\/geturl\.(js|ts)$/.test(x)))
    problems.push(`${f} contains ethers' Node crypto or base64 instead of the browser implementations`);
  if (js.includes('createPublicKey')) problems.push(`${f} contains Node's Ed25519 (createPublicKey)`);
}
if (problems.length > 0) {
  console.error(`build check failed: ${problems.join('; ')}`);
  process.exit(1);
}
console.log(`built dist/index.js and dist/cli.js (bundled: ${[...bundled].sort().join(', ')}); declarations without ethers`);
