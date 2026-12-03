// The esbuild plugin that makes @witnium/chain-verify run in a browser. build.mjs uses
// it for the page and the tests use it to run the page's code through the same shims.
//
// The page builds against this repository's own package (web/package.json:
// "file:.."), so the code it shims is the root's dist/, built from the same
// commit. npm links node_modules/@witnium/chain-verify to the repository root and
// esbuild reports importers by their real path, so the checks below compare
// against the real path of the root's dist/ exactly.
import { existsSync, realpathSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const rootDir = join(here, '..', 'dist');
if (!existsSync(join(rootDir, 'index.js')))
  throw new Error(
    `${rootDir}/index.js is missing: build the package first (npm ci && npm run build at the repository root)`,
  );
const rootDist = realpathSync(rootDir);
const nodeEd25519 = join(rootDist, 'ed25519.js');
const fromRootDist = (importer) => dirname(importer) === rootDist;

/**
 * The only Node APIs @witnium/chain-verify uses: `crypto` (createHash in its bundle,
 * replaced by src/shims/crypto.ts) and dist/ed25519.js (replaced whole by
 * src/shims/ed25519.ts). Anything else that asks for a Node module fails the
 * build, and so does a build in which the Node ed25519.js would be bundled or
 * the package's dist/ is never reached (the shims would not have applied).
 */
export const browserShims = {
  name: 'browser-shims',
  setup(b) {
    let ed25519Shimmed = false;
    b.onStart(() => {
      ed25519Shimmed = false;
    });
    b.onResolve({ filter: /^(node:)?crypto$/ }, (args) => {
      if (!fromRootDist(args.importer))
        throw new Error(`unexpected import of crypto from ${args.importer}`);
      return { path: join(here, 'src/shims/crypto.ts') };
    });
    b.onResolve({ filter: /^\.\/ed25519(\.js)?$/ }, (args) => {
      if (!fromRootDist(args.importer)) return undefined;
      ed25519Shimmed = true;
      return { path: join(here, 'src/shims/ed25519.ts') };
    });
    // Whatever path reached it, the Node implementation must never be bundled.
    b.onLoad({ filter: /ed25519\.js$/ }, (args) => {
      if (args.path === nodeEd25519)
        throw new Error(
          `${nodeEd25519} (Node crypto) would be bundled: the ed25519 shim did not apply`,
        );
      return undefined;
    });
    // Thrown from onEnd, the error fails the build (esbuild reports it as a build error).
    b.onEnd((result) => {
      if (result.errors.length === 0 && !ed25519Shimmed)
        throw new Error(
          `the ed25519 shim never applied: nothing imported ./ed25519 from ${rootDist}`,
        );
    });
  },
};
