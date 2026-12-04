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

Independent verification of Witnium verification packs (formats 2.0, 2.2, 2.3
and 2.4; 2.2 adds Witnium's owner-custody attestation, 2.3 adds ChainAnchorV3
primaries and supplements of 1 to 24 hours to 2.2, and 2.4 adds the signed
environment, `live` or `sandbox`, to 2.3). Pack 2.1 was never issued and is
refused from verify 1.4.0 on. This
package is the one supported verifier distribution. [SPEC.md](SPEC.md) states
every rule it applies.

The package's only runtime dependency is `ajv`: ethers and the `@noble`
hashing and curve code are bundled into `dist/index.js` and `dist/cli.js`,
without ethers' WebSocket provider, so installing the verifier pulls in no
`ws`. Their licenses are in `dist/THIRD_PARTY_LICENSES.txt`. From 2.0.0 the
verifier is plain JavaScript (Ed25519 on `@noble/curves`, SHA-256 on
`@noble/hashes`): `dist/index.js` requires nothing but `ajv` and runs
unchanged in a browser, with no shims. `dist/` holds the two bundles and the
type declarations.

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
  --ethereum-rpc 1=https://your-mainnet-node.example
```

### Witnium's trust file

The package ships Witnium's production trust configuration as
`trust/witnium-trust.json`. The canonical copy is published at
`https://api.witniumchain.com/.well-known/witnium-trust.json`, served by the
chain API from the same file; both copies are byte-identical, SHA-256
`5a89b03641ee1f4ceebe1e3e1fe6ab22fcdb716c26bdff362b91ca970eec78ad`, and the
package's tests check that digest. The verifier never loads it by itself:
`--trust` is required, so you pass whichever file you decided to trust:

```sh
npx witnium-chain-verify --pack pack.json \
  --trust node_modules/@witnium/chain-verify/trust/witnium-trust.json \
  --ethereum-rpc 1=https://your-mainnet-node.example
```

The file says `"environment": "live"` and names Ethereum mainnet (chain 1)
anchors only: hourly ChainAnchorV3 entries (pack 2.3) on
`0x1adbb5526155b949bf6f22210d1c07f710fe2a6b` from 2026-12-02 on, and the
daily ChainAnchorV2 on `0x4bc632ac509f1b77b24f2404760c31c357367522` before.
The verifier reads their events with `eth_getLogs` from each contract's
`fromBlock`, so the RPC must allow log queries over that range. Production
anchored to Sepolia (chain 11155111) before 2026-11-14; those anchors are
retired, and from 2.0.0 the file no longer lists them (see the 2.0.0 changes
below).

Until 1.3.1 the README named `https://witniumchain.com/.well-known/witnium-trust.json`
as the canonical copy. That address is no longer maintained and may be out
of date: use the one above.

Compare the digest with the published file (and, ideally, with a copy you
obtained another way) before relying on it. A bundled copy proves only that
it came with this package.

Exit codes: 0 verified production evidence, 4 verified Witnium sandbox
evidence (test evidence, no evidentiary value), 1 invalid, 3 inconclusive
(RPC unavailable or on the wrong chain, or an anchor not finalized yet),
2 usage or input error. A script that accepts only exit 0 never accepts
sandbox evidence. `--json` prints the full structured result.

```ts
import { verifyPack, parseTrustConfig, JsonRpcEthereumClient } from '@witnium/chain-verify';

const result = await verifyPack(pack, {
  trust: parseTrustConfig(trustJson),
  ethereum: new Map([[1, new JsonRpcEthereumClient('https://your-mainnet-node.example')]]),
});
if (result.verdict === 'verified' && result.environment === 'live') {
  // Production evidence: result.witness, result.inclusions[].validatorSet,
  // result.provenUpperBound, result.residualTrust
}
```

A sandbox pack is also `verified` (under a sandbox trust configuration), with
`environment: 'sandbox'`: test `environment` as well as `verdict` wherever
you accept evidence.

### The Witnium sandbox

The Witnium sandbox issues pack 2.4 with `environment: "sandbox"`: test
evidence with no evidentiary value, from a Besu network (chain 2361) with one
validator, operated by Witnium, anchored to Sepolia (chain 11155111). It
verifies only under a sandbox trust configuration (`"environment":
"sandbox"`), never under the production file, and the verifier labels it:
`verdict: VERIFIED (SANDBOX: test evidence, no evidentiary value)`, exit 4,
`result.environment === 'sandbox'`, and a residual trust that starts with the
sandbox label. A production pack under a sandbox trust configuration is
invalid. Witnium's sandbox trust file ships in the package from 2.1.0 as
`trust/witnium-sandbox-trust.json`; the sandbox API serves the same bytes at
`https://sandbox-api.witniumchain.com/.well-known/witnium-trust.json`. Verify
sandbox packs with it and a Sepolia RPC:

```sh
npx witnium-chain-verify --pack sandbox-pack.json \
  --trust node_modules/@witnium/chain-verify/trust/witnium-sandbox-trust.json \
  --ethereum-rpc 11155111=https://your-sepolia-node.example
```

The Sepolia RPC must serve `eth_getLogs` from the sandbox anchor contract's
`fromBlock` in the trust file. Many free public Sepolia endpoints keep only
recent history and refuse that range (for example "pruned history"); the
verifier then reports INCONCLUSIVE (exit 3), not INVALID. Use your own node, a
provider plan with archive or full log history, or a public gateway that
serves it: `https://sepolia.gateway.tenderly.co` did when we checked on
2026-12-04. Public endpoints change without notice; if one refuses, try
another before suspecting the pack.

## What a verified result rests on

- An honest two-thirds of the Besu validators at the evidence height.
- Witnium's anchoring process recording the validator-set transitions
  truthfully at anchor time. Anyone holding the chain can audit this
  afterwards.
- The Ethereum RPC you chose.
- Your trust configuration.
- Custody of the signing keys and the owner key.

A sandbox result rests on the Witnium sandbox's single validator, operated by
Witnium, instead of an honest two-thirds, and is test evidence only.

Read `inclusions[].validatorSet` for each anchor. Anchors written before the
validator-history scheme prove inclusion, but report the validator set as
not authenticated.

## Changes in 2.1.0

- Ships Witnium's sandbox trust file, `trust/witnium-sandbox-trust.json`
  (`environment: "sandbox"`, chain 2361, Sepolia ChainAnchorV3). No code or
  format change.

## Changes in 2.0.0 (breaking)

- **Trust files need `environment`** (`"live"` or `"sandbox"`). Every trust
  file written for 1.x is refused (exit 2, "missing field(s) environment");
  there is no default. Verify 1.x cannot read a 2.0.0 trust file either
  (exit 2, "unknown field(s) environment"): upgrade together.
- **Sepolia is gone from the bundled trust file**, `trust/witnium-trust.json`
  (new SHA-256 above). It keeps the two mainnet contracts, ChainAnchorV3 and
  ChainAnchorV2.
- **A pack with a Sepolia inclusion is invalid under it** ("the anchor
  contract is not in the trust configuration"), including a pack that also
  carries a mainnet inclusion. The chain API issues packs without Sepolia
  inclusions; download such a pack again. A witness anchored only on Sepolia
  gets no pack (404 `witness_anchor_retired`).
- **Exit 4** for verified sandbox evidence (pack 2.4, `environment:
  "sandbox"`). Exit 0 stays verified production evidence.
- Pack 2.4 and the environment binding (SPEC.md §4.0).
  `VerificationResult.environment` (`live`, `sandbox`, or `null` before the
  issuer signature verified) and `InclusionFinding.network` are new;
  `residualTrustFor` takes the environment.
- Ed25519 and SHA-256 are plain JavaScript (`@noble`), with the same answers
  as before (OpenSSL's cofactorless check plus the small-order refusals).
  `dist/ed25519.js` is gone, and browser builds need no shims: a build that
  replaced `./ed25519` or `crypto` in the package's `dist/` drops those rules.

## Schema

The JSON schemas of packs 2.0, 2.2, 2.3 and 2.4 are
`src/schema/pack-schema.v2.json`, `src/schema/pack-schema.v2.2.json`,
`src/schema/pack-schema.v2.3.json` and `src/schema/pack-schema.v2.4.json` in
this repository, for consumers that validate or store packs. The 2.0 schema is
unchanged by the others. The npm package ships no separate schema files: the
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
