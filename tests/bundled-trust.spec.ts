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
const PUBLISHED_SHA256 = '5a89b03641ee1f4ceebe1e3e1fe6ab22fcdb716c26bdff362b91ca970eec78ad';

const root = join(__dirname, '..');
const bytes = readFileSync(join(root, 'trust', 'witnium-trust.json'));

describe('bundled trust file', () => {
  it('is byte-identical to the published trust file', () => {
    expect(createHash('sha256').update(bytes).digest('hex')).toBe(PUBLISHED_SHA256);
  });

  it('is a valid trust configuration for production (live) evidence', () => {
    const trust = parseTrustConfig(JSON.parse(bytes.toString('utf8')));
    expect(trust.environment).toBe('live');
    expect(trust.besu.chainId).toBe(2360);
  });

  it('names Ethereum mainnet anchors only: ChainAnchorV3 and ChainAnchorV2, no Sepolia', () => {
    const trust = parseTrustConfig(JSON.parse(bytes.toString('utf8')));
    expect(trust.anchors.map((a) => [a.chainId, a.contract, a.kind])).toEqual([
      [1, '0x1adbb5526155b949bf6f22210d1c07f710fe2a6b', 'chain-anchor-v3'],
      [1, '0x4bc632ac509f1b77b24f2404760c31c357367522', 'chain-anchor-v2'],
    ]);
    expect(trust.anchors.some((a) => a.chainId === 11155111)).toBe(false);
  });

  it('ships in the package', () => {
    const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as { files: string[] };
    expect(pkg.files).toContain('trust/witnium-trust.json');
  });
});
