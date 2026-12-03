/**
 * The built page is one self-contained file: no external script, style or
 * font, and a CSP that runs only its own inline script.
 */
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { build } from 'esbuild';
import { describe, expect, it } from 'vitest';
import { buildPage } from '../build.mjs';
import { browserShims } from '../shims-plugin.mjs';

const rootPkg = JSON.parse(
  readFileSync(new URL('../../package.json', import.meta.url), 'utf8'),
) as { name: string; version: string };

describe('the built page', async () => {
  const { html, trustSha256 } = (await buildPage()) as {
    html: string;
    trustSha256: string;
  };

  it('references nothing outside itself', () => {
    // Markup and styles: everything but the one inline script's body, which is checked by the CSP below.
    const parts = html.split(/<script>[\s\S]*<\/script>/);
    expect(parts).toHaveLength(2);
    const outside = parts.join('');
    // Booleans, not toMatch: a failure would otherwise print the whole 380 KiB page.
    expect(/<script\b/i.test(outside)).toBe(false);
    expect(/<link\b/i.test(outside)).toBe(false);
    expect(/@import/i.test(outside)).toBe(false);
    expect(/url\(/i.test(outside)).toBe(false);
    expect(/\s(src|href)\s*=/i.test(outside)).toBe(false);
  });

  it('pins its one inline script in the CSP and allows only https connections', () => {
    const script = /<script>([\s\S]*)<\/script>/.exec(html)![1]!;
    const hash = createHash('sha256').update(script).digest('base64');
    const csp = /http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(
      html,
    )![1]!;
    expect(csp).toBe(
      `default-src 'none'; script-src 'sha256-${hash}' 'unsafe-eval'; style-src 'unsafe-inline'; connect-src https:; base-uri 'none'; form-action 'none'`,
    );
  });

  it('carries the published trust file inline', () => {
    // The digest @witnium/chain-verify's README publishes for trust/witnium-trust.json.
    expect(trustSha256).toBe(
      '72f4f037a900c3e765557f7f241aaf1dc40902f7485cea9ceea28d1f28081ecc',
    );
    expect(html.includes('0x1adbb5526155b949bf6f22210d1c07f710fe2a6b')).toBe(
      true,
    );
  });

  it('names the package and version of this repository and links its release and SHA256SUMS', () => {
    expect(rootPkg.name).toBe('@witnium/chain-verify');
    const v = rootPkg.version;
    for (const s of [
      '"@witnium/chain-verify"',
      `"${v}"`,
      `"https://github.com/witnium/chain-verify/releases/tag/v${v}"`,
      `"https://github.com/witnium/chain-verify/releases/download/v${v}/SHA256SUMS"`,
    ])
      expect(html.includes(s)).toBe(true);
    expect(html.includes('@witnium/verify')).toBe(false);
  });

  it('[hidden] always hides, whatever the element’s own display', () => {
    expect(html.includes('[hidden] { display: none !important; }')).toBe(true);
  });
});

describe('the browser shims', () => {
  it('fail a build in which the package’s ed25519 module was never replaced', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'chain-verify-web-'));
    const entry = join(dir, 'entry.js');
    writeFileSync(entry, 'export const x = 1;\n');
    await expect(
      build({ entryPoints: [entry], bundle: true, write: false, plugins: [browserShims], logLevel: 'silent' }),
    ).rejects.toThrow(/the ed25519 shim never applied/);
  });

  it('fail a build that would bundle the package’s Node ed25519.js', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'chain-verify-web-'));
    const entry = join(dir, 'entry.js');
    const nodeEd25519 = new URL('../../dist/ed25519.js', import.meta.url).pathname;
    writeFileSync(entry, `export * from ${JSON.stringify(nodeEd25519)};\n`);
    await expect(
      build({ entryPoints: [entry], bundle: true, write: false, plugins: [browserShims], logLevel: 'silent' }),
    ).rejects.toThrow(/would be bundled: the ed25519 shim did not apply/);
  });

  it('fail a build that imports crypto from anywhere but the package’s dist/', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'chain-verify-web-'));
    const entry = join(dir, 'entry.js');
    writeFileSync(entry, "import { createHash } from 'crypto'; export { createHash };\n");
    await expect(
      build({ entryPoints: [entry], bundle: true, write: false, plugins: [browserShims], logLevel: 'silent' }),
    ).rejects.toThrow(/unexpected import of crypto/);
  });
});
