# @witnium/chain-verify

The Witnium Chain verifier: an npm package and command line
(`witnium-chain-verify`), and a single-file verification page for the browser
(`web/`). Up to 1.4.2 the package was published as `@witnium/verify` (CLI
`witnium-verify`); from 1.4.3 it is `@witnium/chain-verify`, with the same
code and rules.

## Use it

- **In the browser:** open https://witnium.github.io/chain-verify/, or download
  `witnium-chain-verify.html` from the
  [latest release](https://github.com/witnium/chain-verify/releases/latest) and
  check its SHA-256 against the release's `SHA256SUMS`
  (`shasum -a 256 -c SHA256SUMS`). The downloaded copy works offline from disk;
  only the Ethereum endpoint you enter is contacted. See [web/README.md](web/README.md).
- **On the command line:** `npm i @witnium/chain-verify`, then
  `npx witnium-chain-verify` (below).

## Try it on a public example

[`examples/`](examples/) holds a real production witness that anyone can
check end to end. `Witniumchain.txt` is the 12 bytes `Witniumchain` (no
newline). Witnium Chain witnessed their SHA-256 on 2026-12-03, and
`witniumchain.pack.json` is the verification pack it issued for that witness.
Recompute the fingerprint yourself:

```sh
printf 'Witniumchain' | shasum -a 256
# adc4996f459f0efd931d94c61f1381d3e2c8bb575e7e747ea62805eea3ecdae4
```

Then verify the pack, in the page or on the command line. The verifier
reconstructs the witnessed fingerprint from the proven Besu transaction and
prints it as `dataId`; it must be the value above.

```sh
npm i @witnium/chain-verify
npx witnium-chain-verify --pack examples/witniumchain.pack.json \
  --trust node_modules/@witnium/chain-verify/trust/witnium-trust.json \
  --ethereum-rpc 1=https://your-mainnet-node.example
```

## The package

Independent verification of Witnium verification packs (formats 2.0, 2.2 and 2.3;
2.2 adds Witnium's owner-custody attestation, 2.3 adds ChainAnchorV3 primaries
and supplements of 1 to 24 hours to 2.2). Pack 2.1 was never issued and is
refused from verify 1.4.0 on. This
package is the one supported verifier distribution. [SPEC.md](SPEC.md) states
every rule it applies.

From 1.4.2 the package's only runtime dependency is `ajv`: ethers (with the
`@noble` hashing and curve code it uses) is bundled into `dist/index.js` and
`dist/cli.js`, without its WebSocket provider, so installing the verifier no
longer pulls in `ws`. Their licenses are in `dist/THIRD_PARTY_LICENSES.txt`.
The entry points are unchanged. `dist/` holds those two bundles, `dist/ed25519.js`
(the Ed25519 check, a separate module both bundles require, so a browser build
can replace it) and the type declarations.

A pack shows that a document fingerprint was witnessed on the WitniumChain
Besu network (chain 2360), who signed it, and that it was committed to
Ethereum no later than a given time. Verification needs:

- the pack;
- your trust configuration (SPEC.md §2): issuer keys, the Besu genesis,
  registry code pins and anchor contracts. Obtain these values out of band;
  never take them from a pack;
- an Ethereum JSON-RPC endpoint you choose, for each chain the pack's
  anchors live on. Anchors are read at finalized state.

It needs no Besu RPC and makes no call to Witnium.

```sh
npm i @witnium/chain-verify
npx witnium-chain-verify --pack pack.json --trust trust.json \
  --ethereum-rpc 1=https://your-mainnet-node.example \
  --ethereum-rpc 11155111=https://your-sepolia-node.example
```

### Witnium's trust file

The package ships Witnium's production trust configuration as
`trust/witnium-trust.json`. The canonical copy is published at
`https://api.witniumchain.com/.well-known/witnium-trust.json`, served by the
chain API from the same file; both copies are byte-identical, SHA-256
`72f4f037a900c3e765557f7f241aaf1dc40902f7485cea9ceea28d1f28081ecc`, and the
package's tests check that digest. The verifier never loads it by itself:
`--trust` is required, so you pass whichever file you decided to trust:

```sh
npx witnium-chain-verify --pack pack.json \
  --trust node_modules/@witnium/chain-verify/trust/witnium-trust.json \
  --ethereum-rpc 1=https://your-mainnet-node.example \
  --ethereum-rpc 11155111=https://your-sepolia-node.example
```

Witnesses anchored from 2026-11-14 on are anchored on Ethereum mainnet
(chain 1); earlier ones on Sepolia (chain 11155111). Give an RPC for each
chain your pack's anchors are on. From 2026-12-02 on, mainnet anchors are
hourly ChainAnchorV3 entries (pack 2.3) on
`0x1adbb5526155b949bf6f22210d1c07f710fe2a6b`; the trust file pins it from
1.4.1 on. With 1.4.0's bundled file, a 2.3 pack fails as INVALID (the anchor
contract is not in the trust configuration). The verifier reads ChainAnchorV3
and ChainAnchorV2 events with `eth_getLogs` from each contract's `fromBlock`,
so the RPC must allow log queries over that range.

Until 1.3.1 the README named `https://witniumchain.com/.well-known/witnium-trust.json`
as the canonical copy. That address is no longer maintained and may be out
of date: use the one above.

Compare the digest with the published file (and, ideally, with a copy you
obtained another way) before relying on it. A bundled copy proves only that
it came with this package.

Exit codes: 0 verified, 1 invalid, 3 inconclusive (RPC unavailable or on the
wrong chain, or an anchor not finalized yet), 2 usage or input error. `--json`
prints the full structured result.

```ts
import { verifyPack, parseTrustConfig, JsonRpcEthereumClient } from '@witnium/chain-verify';

const result = await verifyPack(pack, {
  trust: parseTrustConfig(trustJson),
  ethereum: new Map([[1, new JsonRpcEthereumClient('https://your-mainnet-node.example')]]),
});
if (result.verdict === 'verified') {
  // result.witness, result.inclusions[].validatorSet, result.provenUpperBound,
  // result.residualTrust
}
```

## What a verified result rests on

- An honest two-thirds of the Besu validators at the evidence height.
- Witnium's anchoring process recording the validator-set transitions
  truthfully at anchor time. Anyone holding the chain can audit this
  afterwards.
- The Ethereum RPC you chose.
- Your trust configuration.
- Custody of the signing keys and the owner key.

Read `inclusions[].validatorSet` for each anchor. Anchors written before the
validator-history scheme prove inclusion, but report the validator set as
not authenticated.

## Schema

The JSON schemas of packs 2.0, 2.2 and 2.3 are `src/schema/pack-schema.v2.json`,
`src/schema/pack-schema.v2.2.json` and `src/schema/pack-schema.v2.3.json` in
this repository, for consumers that validate or store packs. The 2.0 schema is
unchanged by either. The npm package ships no separate schema files: the
verifier's copies are bundled into `dist/index.js` and `dist/cli.js`, and the
package does not export them.

## Build and test

```sh
npm ci
npm run typecheck && npm test && npm run build && npm run test:dist

cd web            # the page builds against this package's dist/ (run the root build first)
npm ci
npm test && npm run build   # prints the page's path, size and SHA-256
```

## Releases

A tag `vX.Y.Z` equal to `package.json`'s version runs `.github/workflows/release.yml`.
An unprivileged job runs the same checks as CI and builds the npm tarball and
the page. A separate job, in an environment that only `vX.Y.Z` tags may use,
then publishes that exact tarball with no install or build step:

- **1.4.3**, the first version under this name, was published to npm by hand,
  without provenance. When its tag runs, the workflow compares the registry's
  tarball entry by entry (type, path, mode, SHA-256) with the tarball it built.
  If they are identical it skips the publish and says so in the release notes.
  Any difference fails the release.
- **Later versions** are published by the workflow with npm provenance (npm
  trusted publishing from GitHub Actions); `npm view @witnium/chain-verify --json`
  or the npm website shows the attestation.

Each release then gets a GitHub Release with `witnium-chain-verify.html` and
`SHA256SUMS`, and the same file is deployed to GitHub Pages.

## License

MIT, see [LICENSE](LICENSE).
