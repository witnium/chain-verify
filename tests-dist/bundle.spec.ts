/**
 * The published build (dist/, from `npm run build`) against the source: the
 * same verdicts on the chain-API fixture pack, valid and tampered, through
 * the library and the CLI entry; no `ethers` or `ws` dependency; types that
 * name no ethers type. Run with `npm run test:dist` after a build; it fails
 * when dist/ is missing.
 */
import { execFile } from 'child_process';
import { promisify } from 'util';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { JsonRpcEthereumClient } from '../src/anchors';
import { parseTrustConfig } from '../src/trust-config';
import { verifyPack } from '../src/verify';
import { ed25519Verify } from '../src/ed25519';
import { build as esbuild, type Plugin } from 'esbuild';
import { rpcServer } from '../tests/rpc-stub';

const root = join(__dirname, '..');
const dist = join(root, 'dist');
if (!existsSync(join(dist, 'index.js'))) throw new Error('dist/index.js is missing: run `npm run build` first');
// eslint-disable-next-line @typescript-eslint/no-require-imports
const built = require(join(dist, 'index.js')) as typeof import('../src/index');

const fixture = (name: string) => JSON.parse(readFileSync(join(root, 'tests', 'fixtures', name), 'utf8'));
const pack = fixture('pack.json');
const tampered = JSON.parse(JSON.stringify(pack));
tampered.witness.creationTxIndex += 1;

describe('dist bundle', () => {
  let rpc: Awaited<ReturnType<typeof rpcServer>>;
  beforeAll(async () => {
    rpc = await rpcServer(1);
  });
  afterAll(() => new Promise<void>((r) => rpc.server.close(() => r())));

  it.each([
    ['valid', pack, 'verified'],
    ['tampered', tampered, 'invalid'],
  ])('%s pack: the bundle returns exactly what the source returns', async (_name, p, verdict) => {
    const fromSource = await verifyPack(p, {
      trust: parseTrustConfig(fixture('trust.json')),
      ethereum: new Map([[1, new JsonRpcEthereumClient(rpc.url)]]),
    });
    const fromDist = await built.verifyPack(p, {
      trust: built.parseTrustConfig(fixture('trust.json')),
      ethereum: new Map([[1, new built.JsonRpcEthereumClient(rpc.url)]]),
    });
    expect(fromDist.verdict).toBe(verdict);
    expect(JSON.parse(JSON.stringify(fromDist))).toEqual(JSON.parse(JSON.stringify(fromSource)));
  });

  // Async: the RPC stub the CLI calls runs in this process.
  it('the CLI entry runs from dist and exits 0 on a verified pack', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'witnium-chain-verify-dist-'));
    writeFileSync(join(dir, 'p.json'), JSON.stringify(pack));
    writeFileSync(join(dir, 't.json'), JSON.stringify(fixture('trust.json')));
    const { stdout: out } = await promisify(execFile)(
      process.execPath,
      [join(dist, 'cli.js'), '--pack', join(dir, 'p.json'), '--trust', join(dir, 't.json'), '--ethereum-rpc', `1=${rpc.url}`],
      { encoding: 'utf8' },
    );
    expect(out).toMatch(/verdict: VERIFIED/);
  });

  it('is @witnium/chain-verify with the one CLI witnium-chain-verify', () => {
    const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
    expect(pkg.name).toBe('@witnium/chain-verify');
    expect(pkg.bin).toEqual({ 'witnium-chain-verify': 'dist/cli.js' });
    expect(readFileSync(join(dist, 'cli.js'), 'utf8')).toMatch(/^#!\/usr\/bin\/env node\n/);
  });

  it('depends on neither ethers nor ws, and ships no ws code', () => {
    const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
    expect(Object.keys(pkg.dependencies)).toEqual(['ajv']);
    for (const f of ['index.js', 'cli.js']) {
      const js = readFileSync(join(dist, f), 'utf8');
      expect(js).not.toMatch(/require\(["'](ethers|ws)(\/[^"']*)?["']\)/);
      expect(js).not.toMatch(/node_modules\/ws\//);
    }
    expect(readFileSync(join(dist, 'THIRD_PARTY_LICENSES.txt'), 'utf8')).toMatch(/^ethers@6\.17\.0 \(MIT\)/m);
  });

  it('a browser build that replaces ./ed25519 and crypto, as Witnium Vault does, still verifies', async () => {
    // The browser pages' shim rules (web/shims-plugin.mjs here): `crypto`
    // and `./ed25519` imported from the package's dist are replaced; any
    // other Node module fails the build. Here the replacements delegate to Node
    // (this test runs in Node) and count their calls.
    const shims: Plugin = {
      name: 'vault-like-shims',
      setup(b) {
        b.onResolve({ filter: /^(node:)?crypto$/ }, (args) => {
          if (!args.importer.startsWith(dist)) throw new Error(`unexpected import of crypto from ${args.importer}`);
          return { path: 'crypto', namespace: 'shim' };
        });
        b.onResolve({ filter: /^\.\/ed25519$/ }, (args) =>
          args.importer.startsWith(dist) ? { path: 'ed25519', namespace: 'shim' } : undefined,
        );
        // As strict as Vault's src/shims/crypto.ts: SHA-256, hex digests only.
        b.onLoad({ filter: /^crypto$/, namespace: 'shim' }, () => ({
          contents: `exports.createHash = (algorithm) => {
            if (algorithm !== 'sha256') throw new Error('the browser build provides only sha256, not ' + algorithm);
            const h = globalThis.__nodeCrypto.createHash('sha256');
            const api = {
              update(d) { h.update(d); return api; },
              digest(encoding) {
                if (encoding !== 'hex') throw new Error('the browser build provides only hex digests, not ' + encoding);
                return h.digest('hex');
              },
            };
            return api;
          };`,
          loader: 'js',
        }));
        b.onLoad({ filter: /^ed25519$/, namespace: 'shim' }, () => ({
          contents: 'exports.ed25519Verify = (...a) => { globalThis.__edCalls++; return globalThis.__realEd25519(...a); };',
          loader: 'js',
        }));
      },
    };
    const out = await esbuild({
      entryPoints: [join(dist, 'index.js')],
      bundle: true,
      write: false,
      format: 'cjs',
      platform: 'browser',
      plugins: [shims],
      logLevel: 'silent',
    });
    const code = out.outputFiles[0].text;
    expect(code).not.toContain('createPublicKey');
    const g = globalThis as unknown as Record<string, unknown>;
    g.__nodeCrypto = await import('crypto');
    g.__realEd25519 = ed25519Verify;
    g.__edCalls = 0;
    const mod = { exports: {} as typeof import('../src/index') };
    // A browser has no Buffer, require or process.
    new Function('module', 'exports', 'Buffer', 'require', 'process', code)(mod, mod.exports, undefined, undefined, undefined);
    const browser = mod.exports;
    const result = await browser.verifyPack(pack, {
      trust: browser.parseTrustConfig(fixture('trust.json')),
      ethereum: new Map([[1, new browser.JsonRpcEthereumClient(rpc.url)]]),
    });
    expect(result.reason).toBeNull();
    expect(result.verdict).toBe('verified');
    expect(g.__edCalls).toBeGreaterThan(0);
  });
});
