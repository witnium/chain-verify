# Witnium verification packs 2.0, 2.2, 2.3 and 2.4: specification

This document is normative. The JSON schemas are `src/schema/pack-schema.v2.json`
(2.0), `src/schema/pack-schema.v2.2.json` (2.2),
`src/schema/pack-schema.v2.3.json` (2.3) and `src/schema/pack-schema.v2.4.json`
(2.4). Pack 2.2 is 2.0 plus the owner-custody attestation (§4.6). Pack 2.3 is
2.2 with a different way for an inclusion to name its anchor and its S9 priors
(§5.2); it can name ChainAnchorV3 primaries and supplements. Pack 2.4 is 2.3
plus the signed `environment`, `live` or `sandbox` (§4.0); every other rule is
2.3's. The verifier accepts all four and dispatches on the exact version
string; 2.0's rules are unchanged. Pack 2.1
(the same references, for a ChainAnchorV3 of whole UTC days that was replaced
before it was deployed) was never issued, and is refused.
The reference implementation is this package (`@witnium/chain-verify`,
published as `@witnium/verify` up to 1.4.2). The chain API builds packs to
this specification.

All hashes are keccak256 unless stated otherwise. Hex is lowercase and
0x-prefixed. "Fails" means the verdict is `invalid`.

## 1. What a pack proves

A verified pack establishes the following:

1. A witness with id `witnessId` was created by a successful transaction to
   registry `contractAddress`, in a Besu block whose committed seals come from
   a quorum of the validator set in force at that height.
2. The registry is a genuine WitnessRegistry of the stated version. Its
   creation code matches a pin in the trust configuration.
3. For v3–v5: every signer signed the exact payload that is reconstructed
   from the transaction calldata. Each signer key was either the registry's
   constructor key or was added by an owner-signed operation before the
   witness. For v2, only existence is proven (§6).
4. The witness is included in one or more Ethereum anchors. Each is read
   from a trusted anchor contract at finalized state, through the verifier
   user's own RPC. The earliest anchor's Ethereum block time is the proven
   upper bound on the witness's existence (S2).
5. For anchors that carry a validator-history leaf, the validator set used in
   (1) is the set that the anchors committed. Every history-bearing anchor
   on that Ethereum chain, up to and including the proving anchor, commits a
   complete prefix of one history (S9).
6. The evidence comes from the environment the trust configuration is for
   (§4.0): Witnium production (`live`), or the Witnium sandbox.

**Sandbox packs** (pack 2.4, `environment: "sandbox"`) are test evidence with
no evidentiary value. A verified sandbox pack shows the same things (1–5)
about the Witnium sandbox: a Besu network (chain 2361) with one validator,
operated by Witnium, anchored to Sepolia (Ethereum chain 11155111), a public
test network. It does not show that anything was witnessed on Witnium's
production network, and with a single validator run by Witnium, (1) rests on
Witnium alone. A sandbox pack verifies only under a sandbox trust
configuration, and production packs only under a production one. Witnium may
reset the sandbox chain; a pack from before a reset verifies only against the
sandbox trust configuration of its own genesis.

## 2. Trust configuration

The verifier operator supplies the trust configuration. It never comes from
a pack. Every field is required.

Witnium publishes its production trust configuration at
`https://api.witniumchain.com/.well-known/witnium-trust.json`, and the verifier
package ships a byte-identical copy as `trust/witnium-trust.json`. The two
copies must stay byte-identical (one SHA-256; the package tests pin it); a
change to one is a change to both. The sandbox's trust configuration
(`environment: "sandbox"`) is published the same way, at
`https://sandbox-api.witniumchain.com/.well-known/witnium-trust.json`, and the
package ships it as `trust/witnium-sandbox-trust.json` (from verify 2.1.0). The
verifier never selects a trust configuration by itself: the operator passes
one explicitly (`--trust <path>`, or `parseTrustConfig` in code), and the
bundled copy is no default.

```json
{
  "environment": "live",
  "issuers": [{ "publicKey": "0x<32 bytes>", "role": "current" }],
  "identityAttesters": [{ "publicKey": "0x<32 bytes>", "role": "current" }],
  "besu": {
    "chainId": 2360,
    "genesisHash": "0x<block 0 hash>",
    "genesisValidators": ["0x<address>", "…sorted ascending"]
  },
  "registryCode": [
    { "registryVersion": 5, "initCodeHash": "0x<keccak of creation code>", "initCodeLength": 12345 }
  ],
  "anchors": [
    { "chainId": 1, "contract": "0x<address>", "kind": "chain-anchor-v2", "historyFromAnchorId": 1, "fromBlock": 21000000 },
    { "chainId": 1, "contract": "0x<address>", "kind": "chain-anchor-v3", "historyFromAnchorId": null, "fromBlock": 22000000 }
  ]
}
```

- `environment`: `live` (Witnium production) or `sandbox` (the Witnium
  sandbox). It states which evidence the configuration accepts (§4.0); the
  verifier never infers it from chain ids or keys. A configuration without it
  (every one written for verify 1.x) is refused.
- `registryCode`: a registry's deployment transaction must start with pinned
  creation code. The constructor arguments follow it. Witnium publishes the
  pins of its production deployments. Each pin is the code a deployment used,
  harvested from the chain.
- `historyFromAnchorId`: on a `chain-anchor-v2` contract, anchors with
  `anchorId ≥ historyFromAnchorId` carry a history leaf. It is `null` when no
  anchor on the contract does, and always `null` for `chain-anchor-v1` and
  `chain-anchor-v3` (every V3 primary and supplement carries one). A
  configuration may name at most one history-bearing `chain-anchor-v2`
  contract per Ethereum chain; `chain-anchor-v3` contracts may share it.
- `fromBlock`: the first Ethereum block searched for the contract's anchor
  events (its deployment block, or any block before its first history-bearing
  anchor). Required, a non-negative integer, exactly for history-bearing
  contracts (`chain-anchor-v3`, and `chain-anchor-v2` with a
  `historyFromAnchorId`); `null` otherwise. Pack 2.3 discovers E(s) from these
  events (§5.2).

Witnium's production configuration (from verify 2.0.0) names Ethereum mainnet
anchor contracts only: ChainAnchorV3 and ChainAnchorV2. The Sepolia contracts
production anchored to before 2026-11-14 are retired: a pack with an
inclusion on them is invalid under it ("the anchor contract is not in the
trust configuration"), even when it also carries a mainnet inclusion.

Witnium's sandbox configuration (from verify 2.1.0,
`trust/witnium-sandbox-trust.json`) has `environment: "sandbox"`, its own
issuer and identity-attester keys (none shared with production), the sandbox
Besu network (chain 2361, one validator) and one anchor contract, the
sandbox ChainAnchorV3 on Sepolia (chain 11155111). A sandbox reset means a new
genesis and a new file; the retired file stays in the package under
`trust/sandbox-archive/<genesisHash>.json`, unchanged.

Chain 2360's genesis, read from production block 0 (also in
`tests/fixtures/prod-transition-headers.json`). Authenticate these values
independently before you rely on them:

- `genesisHash`: `0xdb960ff784c8c9a031ac834dc6221eb85de7af11c5935b14f89b1ffd6c603c22`
- `genesisValidators`:
  - `0x3e83c05e02f4dba3ed4eb50e038f65d9d1d59cfb`
  - `0x61333eaa3eeb678a2a941f602e2518b0ca88e259`
  - `0xa221875b3fc703304cf23bee9aa013e280ba093c`
  - `0xe31541ba98d9a479d8fa9422e22960cd90e6e4e7`

## 3. Pack structure

| Field | Content |
|---|---|
| `packVersion` | `"2.0"`, `"2.2"`, `"2.3"` or `"2.4"` |
| `environment` | 2.4 only: `"live"` or `"sandbox"`, inside the signed body (§4.0). Packs 2.0 to 2.3 have none: they are production evidence |
| `witness` | `besuChainId`, `contractAddress`, `registryVersion` (2–5), `witnessId`, `creationBlock`, `creationTxIndex` |
| `evidence.headers` | Besu headers as `eth_getBlockByNumber` returns them (header fields only), strictly ascending. Every header must be referenced (§4) |
| `evidence.transactions` | Strictly ordered by `(blockNumber, txIndex)`. Each carries the canonical transaction encoding, the receipt encoding, and Merkle-Patricia proofs of both at key `rlp(txIndex)` |
| `validatorHistory` | Entries `0…N` (§4.4) |
| `inclusions` | One per anchor that includes the witness (§5; 2.3 and 2.4: §5.2) |
| `identityAttestations` | `null` for a pack issued without identity (every public pack); otherwise accounts' attestations for the signer keys that have one |
| `ownerCustodyAttestation` | 2.2 to 2.4: accounts' owner-custody attestation for a v5 registry, `null` for any other (§4.6) |
| `methodology` | Statement version (equal to `packVersion`), its text, and its sha256 |
| `issuer` | The Ed25519 issuer signature over the RFC 8785 canonical body (everything except `issuer`), plus the body's sha256 |

The transactions are exactly these:

- the registry's deployment;
- every owner operation before the witness creation (`addSigningKey`,
  `revokeSigningKey`, `pause`, `unpause`);
- the witness creation.

## 4. Verification rules

Every Ed25519 check in this section (issuer, owner, signer, attestation)
takes a 32-byte public key and a 64-byte signature and applies, from 1.4.2:

1. the public key and the signature's R must each be the canonical encoding
   (y < p) of a point that is not of small order (`[8]P ≠ 0`);
2. the cofactorless equation `[S]B = R + [k]A` (RFC 8032 §5.1.7 states the
   cofactored equation and allows this one), with S < L.

Canonical decoding is RFC 8032's own requirement (§5.1.3); excluding small-order
points is a rejection policy on top of it: without it a small-order key
(e.g. the identity, `01 00…00`) with R = identity and S = 0 verifies for every
message, and registry signing keys come from chain data, where no contract
can check Ed25519 points. An honest signer produces an R of small order only
if its nonce hash is 0 mod L (probability about 2⁻²⁵²).

### 4.0 Environment binding

Right after the schema check, before the issuer signature, the environment
the pack claims is compared with the trust configuration's `environment`.
Packs 2.0, 2.2 and 2.3 claim `live`: they predate the sandbox and only
production issues them. Pack 2.4 claims its `environment`.

| Pack | Trust `live` | Trust `sandbox` |
|---|---|---|
| 2.0, 2.2, 2.3 | as before | fails, naming the pack's own version: "pack 2.2 is production evidence; this trust configuration is for the Witnium sandbox" |
| 2.4 `environment: "live"` | as 2.3 | fails: "the pack claims to be production evidence (environment live); this trust configuration is for the Witnium sandbox" |
| 2.4 `environment: "sandbox"` | fails: "the pack claims to be Witnium SANDBOX evidence (test evidence, no evidentiary value); this trust configuration is production's" | as 2.3, labeled sandbox |

The claim is not authenticated at this point, so the reasons say "claims"; a
mismatch only refuses, so checking it first cannot make anything pass, and the
reason names the likely problem instead of the issuer key. The result's
`environment` is set only after the issuer signature verifies (§4.1), which
covers `environment` like the rest of the body. Every later check still
applies: a sandbox pack under production trust also fails on its issuer key,
its Besu chain id and its anchor contract.

### 4.1 Issuer and methodology

- `issuer.publicKey` must be a trusted issuer.
- `issuer.canonicalBytesSha256` must be the sha256 of the canonical body.
- The Ed25519 signature must verify over those bytes.
- `methodology.statementSha256` must be the sha256 of the statement, and
  `statementVersion` must equal `packVersion`.

### 4.2 Headers and transactions

- Every header's hash is recomputed (Besu QBFT form: extraData re-encoded
  without seals and with round 0) and must equal `hash`.
- Each transaction and its receipt are proven under the header's
  `transactionsRoot` and `receiptsRoot`, at the same key `rlp(txIndex)`. A
  proof with a missing, extra or mismatching node fails.
- Each transaction must decode to its canonical encoding, and every receipt
  must show success.

### 4.3 Registry, owner operations and witness

**Deployment**

- Exactly one transaction has no `to`. Its CREATE address, from the sender
  and the nonce, must be `contractAddress`.
- Its data must start with a pinned creation code of the stated version.
- The constructor arguments must be canonically ABI-encoded:
  - v2: `(string, address, string)`
  - v3–v5: `(string contractId, address authorizedWallet, bytes32 ownerKey, bytes32 initialSigningKey, bool strictSeries)`
- For v3–v5 the receipt must carry `SigningKeyAdded(initialSigningKey, 0)`.

**Owner operations**

- Every other transaction except the creation must call the registry with
  an owner operation, positioned between the deployment and the creation.
- Their nonces must run `1, 2, …` without gaps.
- Each receipt must carry the operation's own event.
- The owner's Ed25519 signature is checked over
  `JSON.stringify({op, contract, nonce, newKey|key})`, with `op` 1 add,
  2 revoke, 3 pause, 4 unpause. Historically, `contract` was signed both
  lowercase and EIP-55 checksummed, so both spellings are accepted and the
  one that verified is reported.
- An operation without a valid owner signature does not fail the pack, but
  is reported. Such an operation shows that the registry wallet acted
  alone.

**Key history**

- Signing keys are the constructor key plus every key added before the
  witness.
- Revocations take effect whoever signed them, because the registry
  enforces them.
- A witness signer must be active at the creation. It must also be the
  constructor key or added with a valid owner signature. Otherwise the pack
  fails.
- Positions are (block, transaction index, log index within the receipt),
  so same-block order is exact.

**Witness**

- The creation calldata must decode as the version's `createWitness`.
- The receipt must carry exactly one `WitnessCreated(witnessId)` from the
  registry, with the calldata's `dataId`.
- The witness id must be reproduced:
  - v4/v5: `sha256(abi.encodePacked(dataId, blockTimestamp, bytes(userTimestamp), nonce, previousWitnessId[, uint64 drandRound, keccak(tlockCiphertext) or 0]))`.
    The event timestamp must be the block time.
  - v3: `sha256(dataId ‖ timestamp ‖ nonce [‖ previousWitnessId])` over the
    lowercase hex text and the calldata timestamp. The calldata witness id
    must equal it.
- Each signer's Ed25519 signature must verify over the payload:
  - v3: `{witnessId, dataId, timestamp, nonce}`
  - v4: `{dataId, userTimestamp, nonce, previousWitnessId, requiredSigners}`
  - v5: the v4 fields plus `{drandRound, tlockCiphertextHash, metadataCommitment, revealAfter}`

  `requiredSigners` is the calldata signer order. Hex is lowercase without
  `0x`, `previousWitnessId` is `null` when zero, and the payload is
  `JSON.stringify` output.
- Fields that the signatures do not cover are reported:
  - v3: `metadataCommitment`, `revealAfter` and the co-signer list
  - v4: `metadataCommitment` and `revealAfter`

### 4.4 Validator history

**Entries**

```
entry_0 = abi.encode(uint256 0, bytes32 genesisHash, address[] S0)
entry_i = abi.encode(uint256 voteHeight, bytes32 voteHeaderHash,
                     uint256 activationHeight, bytes32 activationHeaderHash, address[] S_i)
c_0 = keccak(0x02 ‖ entry_0),  c_i = keccak(0x02 ‖ c_{i−1} ‖ entry_i)
leaf = keccak(0x02 ‖ c_n ‖ uint256 n ‖ uint256 checkpointHeight)
```

Each `S_i` is sorted ascending, lowercase and unique.

**Checks**

- Entry 0 must equal the trust configuration's genesis.
- For each `i ≥ 1`:
  - `activationHeight = voteHeight + 1`.
  - The headers at both heights must be in the pack and match the entry's
    hashes.
  - The activation header's `parentHash` must be the vote header's hash.
  - The set must change by exactly one address, and the vote header must
    carry the decisive vote for it: add `0xff`, remove `0x`.
  - The vote header must be sealed by `S_{i−1}`, and the activation header
    by `S_i`.
- **Sealing:** a header at height `h` is sealed by its *signing set*, the set
  of the latest entry with `activationHeight ≤ h`. Its embedded extraData list
  must equal that set. Its committed seals must recover to distinct members,
  at least ⌈2n/3⌉ of them.
- Every evidence header must be sealed by its signing set.
- An entry belongs to the history at checkpoint `h` iff `voteHeight ≤ h`.
  Genesis always belongs. `n` is the final entry index, not a count.

### 4.5 Identity attestations

- `identityAttestations: null` means the pack was issued without identity.
  The result reports `identity: {included: false}` ("identity: not included
  in this pack"). Identity never affects the verdict on existence, signing
  or anchoring.
- At most one attestation per key, and only for witness signers.
- Attestations are embedded exactly as accounts signed them. Their hex
  fields are compared case-insensitively.
- Each attestation must:
  - be signed by a trusted attester over its RFC 8785 canonical form,
    without `signature`;
  - name the registry;
  - contain the creation block in `[validFromBlock, validUntilBlock)`.
- A signer without an attestation is reported as such.
- Packs 2.2 (from verify 1.3.0), 2.3 and 2.4 may carry a Witnium Vault attestation
  (`purpose: "witnium-vault"`). It has two more fields, `onBehalfOf: true`
  and `authorizationId` (the person's witnessing authorization), with
  `oauthGrantId: null` and `oauthClientId` naming the Witnium Vault backend
  that acted. It states that Witnium Vault signed on behalf of `userId`
  under that authorization, never that the person signed. It is checked like
  any other attestation, and the result keeps `onBehalfOf` and
  `authorizationId` so a consumer can't present it as the person's own
  signature. Pack 2.0 can't carry one. Verify 1.2.1 and earlier
  reject such a pack as not matching its schema.

### 4.6 Owner-custody attestation (packs 2.2 to 2.4)

Witnium's signed statement of who held the registry's owner key:
`{kind: "owner-custody", contractAddress, ownerKey, scheme: "ed25519",
custody, validFromBlock, validUntilBlock, issuedAt, attesterPubkey,
signature}`. `custody` is `vendor-managed` (Witnium held the owner key) or
`customer-declared` (Witnium declares that it never received the private
key, which no signature can prove).

- Presence is fixed by the registry version: a v5 registry's pack must carry
  one (`null` fails, so omitting it cannot hide the claim); any other
  registry's pack must carry `null`.
- It must be signed by a trusted identity attester (the same trust root as
  §4.5) over its RFC 8785 canonical form without `signature`.
- It must name the registry, the owner key the authenticated deployment set
  (§4.3), the deployment transaction's block as `validFromBlock`, and
  `validUntilBlock: null` (v5 has no owner rotation). The creation block must
  not precede `validFromBlock`.
- It is checked for every 2.2, 2.3 and 2.4 pack, public ones included (it names no person
  or organization). Any failure fails the pack.
- The result reports `ownerCustody: {attestation: "valid", custody,
  attesterPublicKey}`, or `{attestation: "none"}` for 2.0 packs and non-v5
  2.2 to 2.4 packs; the residual trust's key-custody line states the attested
  custody.

## 5. Inclusions (S1–S9)

For each inclusion `(ethereumChainId, anchorContract, anchorId)`:

**Reading the anchor**

1. The contract must be in the trust configuration. The verifier user's RPC
   for that chain must report that chain id. For `chain-anchor-v2`,
   `leafFormat()` must be `"witnium-anchor-v2"`.
2. `getAnchor(anchorId)` is read with `eth_call` at the `finalized` block
   tag:
   - Absent at `finalized` but present at `latest`: **inconclusive** (not
     finalized yet).
   - Absent at both: fails.

**Witness leaf**

3. The witness leaf must walk to the anchored root. Internal nodes, odd nodes
   paired with themselves:
   - v1: the raw witness id; internal nodes `keccak(left ‖ right)`.
   - v2: `keccak(0x00 ‖ witnessId ‖ keccak(abi.encode(address contract, uint256 version, bytes32[] signers, bytes32 metadataCommitment, uint256 revealAfter)))`,
     with the commitment recomputed from the calldata (v2 registries:
     `signers = []`, zero metadata, `revealAfter` 0). Internal nodes
     `keccak(0x01 ‖ left ‖ right)`.

**Time**

4. The witness's block time `t` must not exceed the anchor's Ethereum time
   (`createdAt`).
   - For v2 anchors `t` must lie in `[periodStart, periodEnd)` (S1).
   - For v1 anchors a mismatch is only noted. Their upper bound is their own
     Ethereum time (S4).
5. `lag = createdAt − periodEnd` is reported (S3).
   - Every inclusion reports the window `createdAt − t`. Ethereum
     corroborates the validator-asserted Besu time only to within that
     window. For a one-day period that contains `t`, it is at most
     `lag + 1 day`.
   - An anchor is labeled **late anchor** when `lag > MAX_LAG` (3 days),
     or when the window exceeds `MAX_LAG + 1 day`. The
     second case covers periods that are not one UTC day (noted), and legacy
     periods that do not contain `t`.

**Validator history**

6. An anchor with `anchorId < historyFromAnchorId` (or on a v1 contract)
   must carry no history proofs. Its validator set is reported as
   **not authenticated** (S8).
7. Otherwise, with `h` = the anchor's `besuBlockNumber` (S6):
   - The history leaf for the complete prefix through `h`, computed from
     `validatorHistory`, must walk to the root.
   - `priorHistoryProofs` must hold anchors `historyFromAnchorId …
     anchorId − 1` in order. This is `E(s)`: on one contract, anchor-id
     order is Ethereum-position order.
   - Each must be finalized, and its history leaf for the complete prefix
     through its own checkpoint must walk to its root (S9). A missing or
     diverging member fails.
8. If the evidence reaches above `h`, the validator set is
   **not authenticated** (S7). Otherwise, with `H` = the highest prior
   checkpoint:
   - no priors: "first committed by this anchor", as of its Ethereum time;
   - `E ≤ H`: "corroborated by" the first prior with checkpoint ≥ `E`, as of
     that prior's time;
   - otherwise: "transitions after `H` first committed by this anchor".

**Result**

- The earliest inclusion's Ethereum time is the proven upper bound (S2).
- Where the earliest authenticated inclusion is a different anchor, it is
  reported beside it, never merged (S8).
- Anchors on different chains are never compared.

### 5.2 Pack 2.3 and 2.4 inclusions (ChainAnchorV3)

A 2.3 (and 2.4) inclusion is `(ethereumChainId, anchorContract, anchor, witnessProof,
historyProof, priorHistoryProofs)`. `anchor` names the entry:

- `{ "kind": "chain-anchor-v1" | "chain-anchor-v2", "anchorId": n }`;
- `{ "kind": "chain-anchor-v3", "periodStart": n, "entry": "primary" }` or
  `{ …, "entry": { "supplementIndex": i } }`, with `periodStart` a multiple
  of 3600. A ChainAnchorV3 entry is named by its start only: its end is
  contract state, read below, never taken from the pack.

Each prior is `{ anchorContract, anchor: { "kind": "chain-anchor-v2",
anchorId }, siblings, positions }`.

**One snapshot per chain.** The first time a 2.3 or 2.4 pack needs an Ethereum chain,
the verifier fixes that chain's `finalized` block number. Every read of that
chain (anchor state, `MAX_LAG`, and the logs E(s) is discovered from) is made
at that block, so finality advancing meanwhile cannot make state and logs
disagree.

**Reading the entry.** `anchor.kind` must equal the trust configuration's kind
for the contract. v1/V2 anchors are read with `getAnchor(anchorId)`, a
ChainAnchorV3 entry with `primaryOf(periodStart)` or
`supplementOf(periodStart, i)`, all at the snapshot block; absent there but
present at `latest` is **inconclusive**, absent at both fails. A primary that
is a **gap** anchors nothing: the inclusion fails. The entry's history height
is its anchored checkpoint (`cpNumber`, S6); a primary whose effective
checkpoint was later corrected is reported as **checkpoint corrected**.

**The period (S1).** A ChainAnchorV3 primary's period is
`[periodStart, periodEnd)` with `periodEnd` from `primaryOf`: 1 to 24 whole
hours. A supplement with a V3 reference kind (`V3_PRIMARY`, `V3_GAP`,
`V3_CHECKPOINT_FIX`) covers its entry's period, so its `periodEnd` is read
from `primaryOf(periodStart)` at the snapshot (no entry there fails). A
legacy supplement (`LEGACY_ANCHOR`, `LEGACY_ABSENT`) covers the UTC day
`[periodStart, periodStart + 86400)`.

**Witness leaf and time** as in §5 steps 3–5, with that period. For V3
entries `MAX_LAG` is read from the contract, `lag = createdAt − periodEnd`
(S3), and an inclusion is labeled **late anchor** when `lag > MAX_LAG` or the
window `createdAt − t` exceeds `MAX_LAG` plus the entry's length; a V3
period that is not a UTC day is not noted. A supplement is labeled with its
reference kind and reported as self-dated: its Ethereum time is its own, it
is labeled **late anchor** when its lag exceeds `MAX_LAG`, and it never
upgrades an earlier inclusion (S2, S8).

**E(s) (S9.1), from Ethereum, never from the pack.** For the anchor's chain,
the verifier reads, up to the snapshot block and from each contract's
`fromBlock`, in windows of 10,000 blocks, until the range is exhausted:

- every history-bearing `chain-anchor-v2` contract's `AnchorCreated` events
  with `anchorId ≥ historyFromAnchorId`;
- every `chain-anchor-v3` contract's `PrimaryAnchored` and `SupplementAnchored`
  events (a gap carries no history leaf).

They are ordered by `(blockNumber, transactionIndex, logIndex)`. Each event
gives the anchor's root and checkpoint; a ChainAnchorV3 event also gives the
history head `c_n` and index `n` of its history leaf, which the contract
proved in the root, at that checkpoint, before emitting them. The
inclusion's own entry must be among them, with the root, checkpoint number
and hash (and, for a supplement, the reference kind) read from the contract;
E(s) is every event before it, on any of those contracts.

**Legacy supplements (S6).** For a supplement whose event records
`LEGACY_ANCHOR` or `LEGACY_ABSENT`, the pack must carry the Besu header at the
supplement's checkpoint; its hash must equal the anchored checkpoint hash and
it must be sealed by its signing set (§4.4). For `LEGACY_ANCHOR`, the
recorded reference `(refChainId, refContract, refAnchorId, refRoot)` must
name a trusted v1/V2 anchor contract; that chain needs an RPC (else
**inconclusive**); the anchor must exist there at that chain's snapshot, for
the same period, with root `refRoot`, and its checkpoint must not be above the
supplement's.

**The inclusion's own history (S6, S9.2).**

- ChainAnchorV3: `historyProof` must be `null`. The `(c_n, n)` of the entry's
  event must equal the complete prefix of `validatorHistory` through its
  checkpoint: `n` its final entry index and `c_n` its chained hash. The
  contract proves membership, not uniqueness (a root could hold two history
  leaves at one height); comparing with the event makes every verifier use
  the one history the contract checked and emitted.
- ChainAnchorV2: the history leaf for the complete prefix through its
  checkpoint must walk `historyProof` to the root, as in §5 step 7.

**Priors.** `priorHistoryProofs` must name exactly the ChainAnchorV2 members
of E(s), in log order. A missing, extra or reordered prior fails. Each
prior's history leaf for the complete prefix through its own checkpoint must
walk to its root. Each ChainAnchorV3 member of E(s) needs no proof: its
event's `(c_n, n)` must equal the complete prefix through its checkpoint, as
above (S9.2). A diverging member fails.

**Result** as in §5 step 8, with "corroborated by" naming the prior; a V3
prior's Ethereum time is its block's. Anchors on different chains are never
compared. Inclusions with equal Ethereum times are ordered by chain, contract
and entry (packs 2.0 and 2.2: by anchor id, as before), never by their order
in the pack.

**Packs 2.0 and 2.2 on a chain with ChainAnchorV3.** Their inclusions cannot
name a `chain-anchor-v3` contract (it fails). For an inclusion on a chain
whose configuration also lists other history-bearing contracts, S9 is checked
against its own contract's earlier anchors as before, and the result notes
that a pack 2.3 also checks the other contracts.

## 6. Historical capabilities

| Case | What is proven |
|---|---|
| v2 registry witness | Existence (the creation transaction and event in a sealed block) and anchor inclusion. The witness id cannot be recomputed from chain data. |
| v3 witness whose id was derived from mixed-case hex | No pack is built. The chain does not record the original spelling. |
| v3 / v4 witness | Full. Unsigned fields are reported. |
| ChainAnchor v1 anchors, and V2 anchors before `historyFromAnchorId` | Inclusion. The validator set is not authenticated. |
| Witness revocation | Not covered. A pack proves historical existence and authorship. |

## 7. Results

The verdict is one of:

- `verified`
- `invalid`: a claim is false or unproven.
- `inconclusive`: the Ethereum RPC is unavailable or on the wrong chain, or
  an anchor is not finalized. This is never a success.

The verdict says nothing about the environment: a sandbox pack is `verified`
under a sandbox trust configuration. The result's `environment` (`live`,
`sandbox`, or `null` when verification stopped before the issuer signature
verified) says which. Accept production evidence only when `verdict` is
`verified` **and** `environment` is `live`.

The CLI exits 0 for verified production evidence, **4** for verified sandbox
evidence (its first line reads `verdict: VERIFIED (SANDBOX: test evidence, no
evidentiary value)`), 1 for invalid, 3 for inconclusive, and 2 on usage errors
(a trust file without `environment` included). A script that accepts exit 0
only never accepts sandbox evidence.

Each inclusion reports `network`: the name of its Ethereum chain from a fixed
table (`1` "Ethereum mainnet", `11155111` "Sepolia"), `null` for any other
chain id. It is a public fact about the chain id, not trust; the chain id is
always beside it.

Every `verified` result lists its residual trust:

- a sandbox result first says "Witnium sandbox: test evidence, no evidentiary
  value.";
- an honest two-thirds of validators at the evidence height (sandbox: the
  Witnium sandbox's single validator, operated by Witnium);
- Witnium's anchoring at anchor time;
- the chosen Ethereum RPC;
- the trust configuration;
- key custody: generic for packs without an owner-custody attestation; for
  2.2, "Witnium held the owner key (Witnium-attested)…" (`vendor-managed`) or
  "Witnium declares that it did not receive the owner private key; this is
  not cryptographically provable…" (`customer-declared`).

## 8. Chain API

Witnium decided that public packs carry no identity.

| Route | Authentication | Identity |
|---|---|---|
| `GET /v5/contracts/:addr/verification-pack/witnesses/:witnessId` | none (public) | not included (`identityAttestations: null`) |
| `POST /v5/contracts/:addr/verification-pack/witnesses/bulk` (up to 100 ids; `{packs, refused}`) | the registry owner: an accounts-issued token with scope `witnesses:read` whose organization owns the registry, or the admin bearer (a list of an org's witnesses is the owner's) | not included |
| `GET /v5/contracts/:addr/verification-pack/witnesses/:witnessId/with-identity` | accounts-issued dashboard JWT with scope `witnesses:read`, and the caller's organization must own the registry | included |
| webhook delivery to a destination registered for the registry | (the registry owner's endpoint) | included |

Refusals (per id in bulk):

- A witness that is not yet in a confirmed anchor gets HTTP **409**
  (`witness_not_anchored`). There are no pending packs.
- A witness created before automatic anchoring began that its day's
  anchor left out gets 404 (`witness_never_anchored`). No pack will ever
  exist for it.
- A witness anchored only on Sepolia, before production anchoring moved to
  Ethereum mainnet on 2026-11-14, gets 404 (`witness_anchor_retired`).
  Witnium retired those anchors and issues no pack for it. A witness that
  also has a mainnet anchor gets its pack, without the Sepolia inclusion.
- An unknown witness gets 404 (`witness_not_found`).
- Sandbox only: a witness past its retention (sandbox witnesses are deleted
  90 days after creation) gets 410 (`witness_expired`, with `retainedUntil`).
  A pack downloaded before keeps verifying, and stays test evidence.
- A v3 witness that cannot be reconstructed gets 422
  (`witness_unsupported`).

## 9. Evolution

Pack 2.4 is pack 2.3 plus the signed `environment` (§4.0). The Witnium
sandbox issues 2.4 only, always `sandbox`. Production keeps issuing 2.2 and
2.3, which are production evidence by definition; the 2.4 schema allows
`live` so production can move to 2.4 later without another format change.
Verify 2.0.0 also requires `environment` in every trust configuration and
drops the retired Sepolia anchors from Witnium's production one (§2).

Pack 2.3 (§5.2) supports ChainAnchorV3 primaries and supplements of 1 to 24
whole hours on the same tree and history leaf, with E(s) discovered from
Ethereum log positions across every history-bearing contract of a chain. The
chain API's pack builder emits 2.3 for ChainAnchorV3 inclusions.

Results of 2.0 and 2.2 packs keep the 2.0 shape. Results of 2.3 and 2.4
packs also name the anchor entry (`anchor`) in `provenUpperBound`,
`earliestAuthenticated` and every inclusion; `anchorId` is `null` for a
ChainAnchorV3 entry. Pack 2.2 (§4.6) adds the owner-custody attestation to
2.0, and 2.3 and 2.4 keep it; the chain API emits it once accounts serves the
attestation.
Identity (§4.5, §8) is the same in all of them: `identityAttestations` is `null` or
an array, and the result's `identity` is `{included: false}` or
`{included: true, signers}`.
