import { parseTrustConfig } from '../src/trust-config';

const valid = () => ({
  environment: 'live',
  issuers: [{ publicKey: '0x' + '11'.repeat(32), role: 'current' }],
  identityAttesters: [],
  besu: { chainId: 2360, genesisHash: '0x' + '22'.repeat(32), genesisValidators: ['0x' + '01'.repeat(20), '0x' + '02'.repeat(20)] },
  registryCode: [{ registryVersion: 5, initCodeHash: '0x' + '44'.repeat(32), initCodeLength: 10 }],
  anchors: [{ chainId: 1, contract: '0x' + 'aa'.repeat(20), kind: 'chain-anchor-v2', historyFromAnchorId: 1, fromBlock: 100 } as any],
});

describe('trust configuration', () => {
  it('accepts a complete configuration', () => {
    expect(parseTrustConfig(valid()).besu.chainId).toBe(2360);
  });

  it.each(['live', 'sandbox'])('keeps the environment %s', (environment) => {
    expect(parseTrustConfig({ ...valid(), environment }).environment).toBe(environment);
  });

  it.each([
    ['a missing section', (c: any) => delete c.registryCode, /missing field/],
    ['a missing environment (no default: a 1.x trust file)', (c: any) => delete c.environment, /missing field\(s\) environment/],
    ['an unknown environment', (c: any) => (c.environment = 'production'), /environment must be live or sandbox/],
    ['a null environment', (c: any) => (c.environment = null), /environment must be live or sandbox/],
    ['an unknown field', (c: any) => (c.extra = 1), /unknown field/],
    ['no issuer', (c: any) => (c.issuers = []), /at least one key/],
    ['an uppercase key', (c: any) => (c.issuers[0].publicKey = '0x' + 'AA'.repeat(32)), /lowercase/],
    ['an unsorted genesis set', (c: any) => c.besu.genesisValidators.reverse(), /sorted/],
    ['a v1 anchor with history', (c: any) => (c.anchors[0].kind = 'chain-anchor-v1'), /carry no history/],
    ['a missing historyFromAnchorId', (c: any) => delete c.anchors[0].historyFromAnchorId, /missing field/],
    ['an unknown registry version', (c: any) => (c.registryCode[0].registryVersion = 6), /2, 3, 4 or 5/],
    ['a missing fromBlock', (c: any) => delete c.anchors[0].fromBlock, /missing field/],
    ['a history-bearing V2 without fromBlock', (c: any) => (c.anchors[0].fromBlock = null), /fromBlock must be a non-negative integer/],
    ['a negative fromBlock', (c: any) => (c.anchors[0].fromBlock = -1), /fromBlock must be a non-negative integer/],
    ['a fromBlock on a contract without history', (c: any) => (c.anchors[0].historyFromAnchorId = null), /fromBlock must be null/],
    ['a V3 with historyFromAnchorId', (c: any) => (c.anchors[0].kind = 'chain-anchor-v3'), /historyFromAnchorId must be null/],
    [
      'a V3 without fromBlock',
      (c: any) => Object.assign(c.anchors[0], { kind: 'chain-anchor-v3', historyFromAnchorId: null, fromBlock: null }),
      /fromBlock must be a non-negative integer/,
    ],
    ['an unknown anchor kind', (c: any) => (c.anchors[0].kind = 'chain-anchor-v4'), /chain-anchor-v3/],
  ])('rejects %s', (_name, mutate, error) => {
    const c = valid();
    mutate(c);
    expect(() => parseTrustConfig(c)).toThrow(error);
  });
});

describe('trust configuration: several history-bearing contracts (pack 2.3)', () => {
  it('accepts a ChainAnchorV2 and a ChainAnchorV3 on one chain, and V1 without history', () => {
    const c = valid() as any;
    c.anchors.push(
      { chainId: 1, contract: '0x' + 'a3'.repeat(20), kind: 'chain-anchor-v3', historyFromAnchorId: null, fromBlock: 0 },
      { chainId: 1, contract: '0x' + 'a1'.repeat(20), kind: 'chain-anchor-v1', historyFromAnchorId: null, fromBlock: null },
    );
    const t = parseTrustConfig(c);
    expect(t.anchors.map((a) => [a.kind, a.fromBlock])).toEqual([
      ['chain-anchor-v2', 100],
      ['chain-anchor-v3', 0],
      ['chain-anchor-v1', null],
    ]);
  });
});
