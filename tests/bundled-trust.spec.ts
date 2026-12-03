import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { parseTrustConfig } from '../src/trust-config';

/**
 * The bundled trust file is a byte-identical copy of the one Witnium
 * publishes at https://api.witniumchain.com/.well-known/witnium-trust.json
 * (served by the chain API from this same file).
 * Changing either copy means changing both and this digest together.
 */
const PUBLISHED_SHA256 = '72f4f037a900c3e765557f7f241aaf1dc40902f7485cea9ceea28d1f28081ecc';

const root = join(__dirname, '..');
const bytes = readFileSync(join(root, 'trust', 'witnium-trust.json'));

describe('bundled trust file', () => {
  it('is byte-identical to the published trust file', () => {
    expect(createHash('sha256').update(bytes).digest('hex')).toBe(PUBLISHED_SHA256);
  });

  it('is a valid trust configuration', () => {
    const trust = parseTrustConfig(JSON.parse(bytes.toString('utf8')));
    expect(trust.besu.chainId).toBe(2360);
  });

  it('ships in the package', () => {
    const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as { files: string[] };
    expect(pkg.files).toContain('trust/witnium-trust.json');
  });
});
