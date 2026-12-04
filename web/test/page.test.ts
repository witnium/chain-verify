/**
 * The page's verification and report, end to end in Node: the page's code
 * bundled for the browser as the page is (test/page-bundle.ts), on the chain
 * API's fixture pack read through the real JSON-RPC client against a local
 * stub, and on a real Chain pack 2.3 with the bundled trust file and recorded
 * Ethereum answers.
 */
import { readFileSync } from 'node:fs';
import {
  endpointLabel,
  SUGGESTED_RPCS,
  suggestedHost,
  UNNAMED_ENDPOINT,
} from '../src/endpoints.js';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { EthereumClient, VerificationResult } from '@witnium/chain-verify';
import type { Outcome, Run } from '../src/check.js';
import type { VNode } from '../src/tree.js';
import { loadPage, type Page } from './page-bundle.js';
import { rpcServer } from './rpc-stub.js';

const read = (url: URL) => readFileSync(url, 'utf8');
const PACK = read(
  new URL('../../tests/fixtures/pack.json', import.meta.url),
);
const TRUST = JSON.parse(
  read(new URL('../../tests/fixtures/trust.json', import.meta.url)),
) as unknown;
const REGISTRY = (JSON.parse(PACK) as { witness: { contractAddress: string } })
  .witness.contractAddress;
const OTHER_REGISTRY = '0x' + '12'.repeat(20);
const KEY_PATH = '/v3/stand-in-api-key-0123456789';
const BUILD = {
  name: '@witnium/chain-verify',
  version: '1.4.3',
  release: 'https://github.com/witnium/chain-verify/releases/tag/v1.4.3',
  sha256sums:
    'https://github.com/witnium/chain-verify/releases/download/v1.4.3/SHA256SUMS',
  trustSha256: 'f'.repeat(64),
  commit: 'test',
};
const CHECKED_AT = new Date('2026-12-02T12:00:00Z');

let page: Page;
let code: string;
let rpc: Awaited<ReturnType<typeof rpcServer>>;

beforeAll(async () => {
  ({ page, code } = await loadPage());
  rpc = await rpcServer(1, { leafFormat: 'witnium-anchor-v2' });
});
afterAll(() => new Promise<void>((r) => rpc.server.close(() => r())));

const fixtureTrust = () => page.parseTrustConfig(TRUST);
const connect = (url: string) => new page.JsonRpcEthereumClient(url);

function runOf(
  packText: string,
  registry: string,
  fromPack = false,
  endpoint = rpc.url(KEY_PATH),
): Run {
  return {
    packText,
    packName: 'pack.json',
    registry: { address: registry, fromPack },
    endpoints: new Map([[1, endpoint]]),
  };
}

async function verifyText(
  run: Run,
  trust = fixtureTrust(),
  connectTo: (url: string) => EthereumClient = connect,
) {
  const outcome = await page.check(run, { trust, connect: connectTo });
  const tree = page.report(outcome, {
    run,
    build: BUILD,
    checkedAt: CHECKED_AT,
  });
  return { outcome, tree, text: page.toText(tree) };
}

const tamper = (f: (pack: Record<string, any>) => void) => {
  const p = JSON.parse(PACK) as Record<string, any>;
  f(p);
  return JSON.stringify(p);
};

function links(n: VNode | string): string[] {
  if (typeof n === 'string') return [];
  return [
    ...(n.tag === 'a' ? [n.attrs.href!] : []),
    ...n.children.flatMap(links),
  ];
}

describe('the bundle the tests run', () => {
  it('is plain JavaScript: no Node crypto, no shims', () => {
    expect(code).not.toMatch(
      /require\(["'](node:)?crypto["']\)|from ["'](node:)?crypto["']/,
    );
    expect(code).not.toContain('createPublicKey');
  });
});

describe('a verified chain-API pack', () => {
  let outcome: Outcome;
  let text: string;
  beforeAll(async () => {
    ({ outcome, text } = await verifyText(runOf(PACK, REGISTRY)));
  });

  it('verifies through the browser bundle and the JSON-RPC client', () => {
    expect(outcome).toMatchObject({
      verdict: 'verified',
      reason: null,
      onPinnedRegistry: true,
    });
    expect(rpc.calls).toContain('eth_call');
  });

  it('leads with the Ethereum time and says where it comes from', () => {
    const bound = outcome.chain.provenUpperBound!;
    expect(text).toContain(
      `This witness existed no later than ${page.utc(bound.ethereumTime)}.`,
    );
    expect(text).toMatch(/\d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC/);
    expect(text).toContain('That time comes from Ethereum, not from Witnium');
  });

  it('shows the witness and every signer with its authorization', () => {
    const w = outcome.chain.witness!;
    expect(w.signers.length).toBeGreaterThan(0);
    for (const s of w.signers)
      expect(text).toContain(
        s.pubKey.startsWith('0x') ? s.pubKey : `0x${s.pubKey}`,
      );
    expect(text).toContain(w.contractAddress);
    expect(text).toContain(
      'The proof shows which keys signed, not who held them',
    );
    expect(text).toContain(
      page.describeRef(outcome.chain.inclusions[0]!.anchor),
    );
  });

  it('states the residual trust verbatim and that the registry was entered', () => {
    expect(text).toContain('What this result rests on');
    for (const line of outcome.chain.residualTrust)
      expect(text).toContain(line);
    expect(text).toContain('(entered by you)');
    expect(text).not.toContain('taken from the pack');
  });

  it('shows the environment the verifier established: production (live)', () => {
    expect(outcome.chain.environment).toBe('live');
    expect(text).toContain('Environment');
    expect(text).toContain('Witnium production (live).');
    expect(text).not.toContain('SANDBOX');
  });

  it('labels a verified sandbox result as test evidence with no evidentiary value', () => {
    // The page bundles the production trust file, under which a sandbox pack is invalid; the
    // report still labels a sandbox result (one a sandbox trust file verified) wherever it shows one.
    const sandbox: Outcome = {
      ...outcome,
      chain: { ...outcome.chain, environment: 'sandbox' },
    };
    const tree = page.report(sandbox, {
      run: runOf(PACK, REGISTRY),
      build: BUILD,
      checkedAt: CHECKED_AT,
    });
    const sandboxText = page.toText(tree);
    expect(sandboxText).toContain('Verified: SANDBOX test evidence');
    expect(sandboxText).toContain(
      'Witnium sandbox: test evidence, no evidentiary value.',
    );
    expect(JSON.stringify(tree)).toContain('banner verified sandbox');
  });

  it('does not name an endpoint that is not a suggested one, not even by host', () => {
    expect(text).toContain(`${UNNAMED_ENDPOINT} (Ethereum mainnet)`);
    expect(text).not.toContain('127.0.0.1');
    expect(text).not.toContain('stand-in-api-key');
  });

  it('labels each signer as a signing key', () => {
    const n = outcome.chain.witness!.signers.length;
    expect(text).toContain(n === 1 ? 'Signing key' : `Signing key ${n} of ${n}`);
    expect(text).not.toMatch(/Signer \d|Signed by key/);
  });

  it('renders every signer when there are several', () => {
    const w = outcome.chain.witness!;
    const second = {
      ...w.signers[0]!,
      pubKey: '0x' + 'ab'.repeat(32),
      authorization: 'owner-signed-add' as const,
      addedAt: { block: 4242, txIndex: 0, logIndex: 1 },
    };
    const chain: VerificationResult = {
      ...outcome.chain,
      witness: { ...w, signers: [w.signers[0]!, second] },
    };
    const two = page.toText(
      page.report(
        { ...outcome, chain },
        { run: runOf(PACK, REGISTRY), build: BUILD, checkedAt: CHECKED_AT },
      ),
    );
    expect(two).toContain('Signing key 1 of 2');
    expect(two).toContain('Signing key 2 of 2');
    expect(two).toContain(second.pubKey);
    expect(two).toContain(
      'added by an owner-signed operation in Witnium Chain block 4,242',
    );
  });
});

describe('the registry pin', () => {
  it('marks a registry taken from the pack', async () => {
    const { outcome, text } = await verifyText(runOf(PACK, REGISTRY, true));
    expect(outcome.verdict).toBe('verified');
    expect(text).toContain('(taken from the pack)');
    expect(text).toContain('compare it with your own records');
  });

  it('fails on another registry, and shows what was checked and what that rests on', async () => {
    const { outcome, text } = await verifyText(runOf(PACK, OTHER_REGISTRY));
    expect(outcome).toMatchObject({
      verdict: 'invalid',
      onPinnedRegistry: false,
      chain: { verdict: 'verified' },
    });
    expect(text).toContain('Not verified');
    expect(text).toContain(`not on the registry entered (${OTHER_REGISTRY})`);
    expect(text).toContain('What was checked');
    expect(text).toContain('The witness on Witnium Chain');
    expect(text).not.toContain('existed no later than');
    // Partial checks shown as passed carry the residual trust they rest on, verbatim.
    expect(text).toContain('What this result rests on');
    for (const line of outcome.chain.residualTrust)
      expect(text).toContain(line);
    expect(text).not.toMatch(/genuine|proves a real witness/);
  });
});

describe('a tampered pack', () => {
  it.each([
    [
      'a moved transaction index',
      (p: Record<string, any>) => (p.witness.creationTxIndex += 1),
    ],
    [
      'a forged issuer signature (Ed25519, in the browser bundle)',
      (p: Record<string, any>) =>
        (p.issuer.signature = p.issuer.signature.replace(/.$/, (c: string) =>
          c === '0' ? '1' : '0',
        )),
    ],
  ])(
    '%s fails with the reason and nothing that looks verified',
    async (_why, f) => {
      const { outcome, text } = await verifyText(runOf(tamper(f), REGISTRY));
      expect(outcome.verdict).toBe('invalid');
      expect(outcome.chain.verdict).toBe('invalid');
      expect(text).toContain('Not verified');
      expect(text).toContain(`Reason: ${outcome.reason}`);
      expect(text).not.toContain('existed no later than');
      expect(text).not.toContain('What was checked');
      expect(text).not.toContain('What this result rests on');
    },
  );
});

describe('an endpoint that does not answer', () => {
  it('is inconclusive, says it is not a failure of the evidence, and keeps the URL out', async () => {
    const { outcome, text } = await verifyText(
      runOf(PACK, REGISTRY, false, `http://127.0.0.1:1${KEY_PATH}`),
    );
    expect(outcome.verdict).toBe('inconclusive');
    expect(text).toContain('Could not finish');
    expect(text).toContain('This is not a failure of the evidence: try again');
    expect(text).not.toContain('stand-in-api-key');
  });
});

/**
 * A provider that answers every call with a JSON-RPC error echoing part of the URL it was
 * called on, as real providers do ("invalid API key …", "project … not found").
 */
function echoServer(
  echo: (url: URL) => string,
): Promise<{ base: string; server: Server }> {
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      const { id } = JSON.parse(body) as { id: number };
      const message = echo(new URL(req.url!, 'http://stub'));
      res.setHeader('content-type', 'application/json');
      res.end(
        JSON.stringify({
          jsonrpc: '2.0',
          id,
          error: { code: -32000, message },
        }),
      );
    });
  });
  return new Promise((resolve) =>
    server.listen(0, '127.0.0.1', () =>
      resolve({
        base: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
        server,
      }),
    ),
  );
}

describe('the verifier result the page decides on and shows', () => {
  it('is exactly what verifyPack returned', async () => {
    const run = runOf(PACK, REGISTRY);
    const { outcome } = await verifyText(run);
    const direct = await page.verifyPack(JSON.parse(PACK), {
      trust: fixtureTrust(),
      ethereum: new Map([[1, connect(rpc.url(KEY_PATH))]]),
    });
    expect(outcome.chain).toEqual(direct);
  });

  it('is not touched by an endpoint path that equals part of the registry', async () => {
    // Round 2 regression: a scrubber removed "/d313"-like path parts from the whole result,
    // corrupting the registry address into a false mismatch.
    const part = REGISTRY.slice(2, 6);
    const { outcome, text } = await verifyText(
      runOf(PACK, REGISTRY, false, rpc.url(`/${part}`)),
    );
    expect(outcome).toMatchObject({
      verdict: 'verified',
      onPinnedRegistry: true,
    });
    expect(outcome.chain.witness!.contractAddress).toBe(REGISTRY);
    expect(text).toContain(REGISTRY);
  });
});

describe('a client that throws something other than an RPC error', () => {
  it.each([
    [
      'from a call',
      () =>
        ({
          chainId: () =>
            Promise.reject(
              new TypeError(
                'fetch failed for https://rpc.example.com/v3/THROWNKEY77aa',
              ),
            ),
        }) as unknown as EthereumClient,
    ],
    [
      'when connecting',
      () => {
        throw new Error('bad URL https://rpc.example.com/v3/THROWNKEY77aa');
      },
    ],
  ])('%s: the report names no part of the endpoint', async (_why, connectTo) => {
    // A host alone can carry an account id (QuickNode, Chainstack); a stand-in here.
    const run = runOf(
      PACK,
      REGISTRY,
      false,
      'https://acct-HOSTID5d1e.quiknode.example/v3/THROWNKEY77aa',
    );
    const outcome = await page
      .check(run, { trust: fixtureTrust(), connect: connectTo })
      .catch((e: Error) => e);
    if (outcome instanceof Error) {
      // connect() fails before verification: main.ts shows this message.
      expect(outcome.message).toBe(
        'chain 1, connect: the endpoint you entered (address not shown) failed, or gave an answer the verifier cannot use',
      );
      return;
    }
    expect(outcome.verdict).toBe('inconclusive');
    expect(outcome.reason).toBe(
      'Ethereum RPC: chain 1, chainId: the endpoint you entered (address not shown) failed, or gave an answer the verifier cannot use',
    );
    const tree = page.report(outcome, {
      run,
      build: BUILD,
      checkedAt: CHECKED_AT,
    });
    for (const part of ['THROWNKEY77aa', 'HOSTID5d1e', 'quiknode'])
      expect(JSON.stringify(tree)).not.toContain(part);
  });

  it('names a suggested endpoint by its host, and nothing more of its URL', async () => {
    const run = runOf(
      PACK,
      REGISTRY,
      false,
      'https://mainnet.gateway.tenderly.co/SUGGESTEDKEY31c',
    );
    const outcome = await page.check(run, {
      trust: fixtureTrust(),
      connect: () =>
        ({
          chainId: () =>
            Promise.reject(new TypeError('fetch failed: SUGGESTEDKEY31c')),
        }) as unknown as EthereumClient,
    });
    expect(outcome.reason).toBe(
      'Ethereum RPC: chain 1, chainId: mainnet.gateway.tenderly.co failed, or gave an answer the verifier cannot use',
    );
    const tree = JSON.stringify(
      page.report(outcome, { run, build: BUILD, checkedAt: CHECKED_AT }),
    );
    expect(tree).toContain('mainnet.gateway.tenderly.co');
    expect(tree).not.toContain('SUGGESTEDKEY31c');
  });
});

describe('a leafFormat() answer the verifier refuses', () => {
  async function withLeafFormat(leafFormat: string, path: string) {
    const stub = await rpcServer(1, { leafFormat });
    try {
      const run = runOf(PACK, REGISTRY, false, stub.url(path));
      const shown = await verifyText(run);
      const direct = await page.verifyPack(JSON.parse(PACK), {
        trust: fixtureTrust(),
        ethereum: new Map([[1, connect(stub.url(path))]]),
      });
      return { ...shown, direct };
    } finally {
      await new Promise<void>((r) => stub.server.close(() => r()));
    }
  }

  it('is refused as before, but the reason cannot carry what the endpoint wrote', async () => {
    // The endpoint answers with its own URL and key (28 bytes: fits a bytes32).
    const leaked = await withLeafFormat(
      'https://r.io/RETURNEDKEY77aa',
      '/RETURNEDKEY77aa',
    );
    const unknown = await withLeafFormat('witnium-anchor-v9', '/v3/plain');
    for (const r of [leaked, unknown]) {
      expect(r.outcome.verdict).toBe('invalid');
      expect(r.outcome.verdict).toBe(r.direct.verdict);
      expect(r.outcome.reason).toMatch(
        /: leafFormat\(\) is "unrecognized-by-page"$/,
      );
    }
    // The same refusal at the same step as the verifier's own, unwrapped run.
    expect(leaked.direct.reason).toContain(
      'leafFormat() is "https://r.io/RETURNEDKEY77aa"',
    );
    expect(leaked.outcome.reason).toBe(
      leaked.direct.reason!.replace(
        'https://r.io/RETURNEDKEY77aa',
        'unrecognized-by-page',
      ),
    );
    expect(leaked.outcome.chain).toEqual(unknown.outcome.chain);
    const everything = JSON.stringify(leaked.tree);
    for (const part of ['RETURNEDKEY77aa', 'r.io']) {
      expect(everything).not.toContain(part);
      expect(leaked.text).not.toContain(part);
    }
  });

  it('is passed on unchanged when accepted, and the result is the verifier’s own', async () => {
    const accepted = await withLeafFormat('witnium-anchor-v2', '/v3/plain');
    expect(accepted.outcome.verdict).toBe('verified');
    expect(accepted.outcome.chain).toEqual(accepted.direct);
  });
});

describe('a provider error that echoes the endpoint URL', () => {
  it.each([
    [
      'the key only',
      '/v3/KEYONLY7f3a9c21',
      (u: URL) => `invalid API key ${u.pathname.split('/')[2]}`,
      'KEYONLY7f3a9c21',
    ],
    [
      'a path segment only',
      '/project-PATHSEG55b2/rpc',
      (u: URL) => `unknown project ${u.pathname.split('/')[1]}`,
      'PATHSEG55b2',
    ],
    [
      'a query parameter only',
      '/rpc?apikey=QUERYTOK9e41d0',
      (u: URL) => `bad apikey ${u.searchParams.get('apikey')}`,
      'QUERYTOK9e41d0',
    ],
    [
      'the whole URL',
      '/v3/WHOLEURL0c8d2e?token=WHOLETOKa1b2c3', // gitleaks:allow (a stand-in, not a key)
      (u: URL) => `refused ${u.href}`,
      'WHOLEURL0c8d2e',
    ],
  ])(
    '%s never reaches the report or its raw JSON',
    async (_why, path, echo, secret) => {
      const stub = await echoServer(echo);
      try {
        const { outcome, tree, text } = await verifyText(
          runOf(PACK, REGISTRY, false, stub.base + path),
        );
        expect(outcome.verdict).toBe('inconclusive');
        expect(outcome.reason).toMatch(
          /^Ethereum RPC: chain 1, \w+: the endpoint you entered \(address not shown\) failed, or gave an answer the verifier cannot use$/,
        );
        // The verifier adds "Ethereum RPC: "; the page's own text does not repeat it.
        expect(outcome.reason!.startsWith('Ethereum RPC: chain 1, ')).toBe(true);
        expect(outcome.reason!.split('Ethereum RPC').length).toBe(2);
        // Everything rendered: text, attributes and the raw JSON in <details>.
        const everything = JSON.stringify(tree);
        expect(everything).toContain('Full verifier result (JSON)');
        for (const part of [secret, path, 'WHOLETOK', 'apikey=', '127.0.0.1']) {
          expect(everything).not.toContain(part);
          expect(text).not.toContain(part);
        }
      } finally {
        await new Promise<void>((r) => stub.server.close(() => r()));
      }
    },
  );

  it('keeps an HTTP status, which names nothing of the URL', async () => {
    const server = createServer((_req, res) => {
      res.statusCode = 429;
      res.end('rate limited for key STATUSKEY4411');
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    try {
      const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/v3/STATUSKEY4411`;
      const { outcome, tree } = await verifyText(
        runOf(PACK, REGISTRY, false, url),
      );
      expect(outcome.reason).toMatch(
        /^Ethereum RPC: chain 1, \w+: the endpoint you entered \(address not shown\) answered HTTP 429$/,
      );
      expect(JSON.stringify(tree)).not.toContain('STATUSKEY4411');
      expect(JSON.stringify(tree)).not.toContain('127.0.0.1');
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });
});

describe('what the page reads from a pack before verifying', () => {
  it('names the registry and asks for endpoints on trusted chains only', () => {
    const named = page.inspect(PACK, fixtureTrust());
    expect(named).toMatchObject({
      packVersion: '2.0',
      registry: REGISTRY,
      requiredChains: [1],
      optionalChains: [],
    });
    const bundled = page.inspect(
      PACK,
      page.parseTrustConfig(page.bundledTrust),
    );
    // 2.0.0: the bundled trust file names Ethereum mainnet only.
    expect(bundled).toMatchObject({
      requiredChains: [1],
      optionalChains: [],
    });
    const untrusted = page.inspect(
      tamper((p) => (p.inclusions[0].ethereumChainId = 5)),
      fixtureTrust(),
    );
    expect(untrusted).toMatchObject({
      requiredChains: [],
      optionalChains: [1],
    });
  });

  it('refuses what is not a pack', () => {
    expect(() => page.inspect('not json', fixtureTrust())).toThrow(
      page.PackError,
    );
    expect(() =>
      page.inspect('{"packVersion":"2.0","witness":{}}', fixtureTrust()),
    ).toThrow(/registry/);
  });
});

/**
 * The public example: a real Chain pack 2.3 (ChainAnchorV3) that Witnium Chain issued for its
 * witness of the 12 bytes "Witniumchain" (examples/, 2026-12-03 08:47 UTC), and the Ethereum
 * mainnet answers this package's verifier got for it, recorded from the public endpoint
 * https://mainnet.gateway.tenderly.co. Replayed, so the test needs no network; a call the
 * recording does not hold fails the test.
 */
describe('a real Chain pack 2.3 with the bundled trust file', () => {
  const PACK_23 = read(
    new URL('../../examples/witniumchain.pack.json', import.meta.url),
  );
  const RECORDED = JSON.parse(
    read(new URL('./fixtures/witniumchain.pack.rpc.json', import.meta.url)),
  ) as { method: string; args: unknown[]; result: unknown }[];
  const REGISTRY_23 = '0x1386fbfd0ce601c5cda7008c94c85b45dbf54666';
  const ANCHOR_V3 = '0x1adbb5526155b949bf6f22210d1c07f710fe2a6b';

  function replay(): EthereumClient {
    const answers = new Map(
      RECORDED.map((c) => [`${c.method}${JSON.stringify(c.args)}`, c.result]),
    );
    return new Proxy({} as EthereumClient, {
      get:
        (_t, method: string) =>
        async (...args: unknown[]) => {
          const key = `${method}${JSON.stringify(args)}`;
          if (!answers.has(key))
            throw new Error(`unrecorded Ethereum call ${key}`);
          return answers.get(key);
        },
    });
  }

  it('verifies and explains the ChainAnchorV3 anchor', async () => {
    const run: Run = {
      ...runOf(PACK_23, REGISTRY_23),
      endpoints: new Map([
        [1, 'https://mainnet.gateway.tenderly.co/stand-in-api-key-0123456789'],
      ]),
    };
    const { outcome, tree, text } = await verifyText(
      run,
      page.parseTrustConfig(page.bundledTrust),
      () => replay(),
    );
    expect(outcome).toMatchObject({ verdict: 'verified', reason: null });
    expect(text).toContain('This witness existed no later than ');
    expect(text).toContain(
      'the ChainAnchorV3 primary starting 2026-12-02T14:00Z',
    );
    expect(text).toContain('Owner key');
    expect(links(tree)).toEqual([`https://etherscan.io/address/${ANCHOR_V3}`]);
    // A suggested endpoint: named by its host.
    expect(text).toContain('mainnet.gateway.tenderly.co (Ethereum mainnet)');
    expect(JSON.stringify(tree)).not.toContain('stand-in-api-key');
  });

  it('never names an endpoint whose host carries an account id, on success either', async () => {
    const run: Run = {
      ...runOf(PACK_23, REGISTRY_23),
      endpoints: new Map([
        [1, 'https://nd-ACCT-417-829.p2pify.example/stand-in-api-key-0123456789'],
      ]),
    };
    const { outcome, tree, text } = await verifyText(
      run,
      page.parseTrustConfig(page.bundledTrust),
      () => replay(),
    );
    expect(outcome.verdict).toBe('verified');
    expect(text).toContain(`${UNNAMED_ENDPOINT} (Ethereum mainnet)`);
    const everything = JSON.stringify(tree);
    for (const part of ['ACCT-417-829', 'p2pify', 'stand-in-api-key']) {
      expect(everything).not.toContain(part);
      expect(text).not.toContain(part);
    }
  });
});

describe('which endpoints the page names', () => {
  it.each([
    ['https://mainnet.gateway.tenderly.co/some/path?key=x', 'mainnet.gateway.tenderly.co'],
    ['https://rpc.mevblocker.io', 'rpc.mevblocker.io'],
    ['https://ethereum-sepolia-rpc.publicnode.com/', 'ethereum-sepolia-rpc.publicnode.com'],
    ['http://mainnet.gateway.tenderly.co', null],
    ['https://mainnet.gateway.tenderly.co:8443', null],
    ['https://user:pw@evil.mainnet.gateway.tenderly.co', null],
    ['https://ethereum-rpc.publicnode.com', null],
    ['https://acct-1234.quiknode.pro/abc', null],
    ['not a url', null],
  ])('%s → %s', (url, host) => {
    expect(suggestedHost(url)).toBe(host);
    expect(endpointLabel(url)).toBe(host ?? UNNAMED_ENDPOINT);
  });

  it('suggests exactly the endpoints it names', () => {
    expect(Object.values(SUGGESTED_RPCS).flat().map(suggestedHost)).toEqual([
      'mainnet.gateway.tenderly.co',
      'rpc.mevblocker.io',
      'ethereum-sepolia-rpc.publicnode.com',
    ]);
  });
});
