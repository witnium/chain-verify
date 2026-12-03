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
// The build fails if a bundle still requires ethers or ws, or if a
// declaration file imports ethers.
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
  // ed25519 stays its own file (dist/ed25519.js), required by the two bundles
  // as `./ed25519` exactly as in 1.4.1: the browser pages (web/ here, and Witnium Vault's) replace
  // that module (Node crypto there) by matching this specifier.
  entryPoints: [join(root, 'src/index.ts'), join(root, 'src/cli.ts'), join(root, 'src/ed25519.ts')],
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
      name: 'no-ws-separate-ed25519',
      setup(b) {
        b.onResolve({ filter: /^\.\/ed25519$/ }, (args) =>
          args.importer.endsWith('ed25519.ts') ? undefined : { path: './ed25519', external: true },
        );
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
for (const f of ['index.js', 'cli.js', 'ed25519.js']) {
  const js = readFileSync(join(dist, f), 'utf8');
  for (const m of ['ethers', 'ws']) {
    if (new RegExp(`require\\(["']${m}(/[^"']*)?["']\\)`).test(js)) problems.push(`${f} requires ${m}`);
  }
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
  if (!js.includes('require("./ed25519")')) problems.push(`${f} does not require ./ed25519`);
  if (js.includes('createPublicKey')) problems.push(`${f} inlines the ed25519 module`);
}
if (problems.length > 0) {
  console.error(`build check failed: ${problems.join('; ')}`);
  process.exit(1);
}
console.log(`built dist/index.js, dist/cli.js and dist/ed25519.js (bundled: ${[...bundled].sort().join(', ')}); declarations without ethers`);
