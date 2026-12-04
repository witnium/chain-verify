/**
 * Verify a verification pack 2.0, 2.2, 2.3 or 2.4 (SPEC.md).
 *
 * Order of checks:
 *   1. shape (JSON schema); 1b. the environment the pack claims against the
 *      trust configuration's (SPEC.md §4.0); issuer signature (trusted key),
 *      methodology hash
 *   2. Besu headers: every header's hash recomputed from its fields
 *   3. transactions and receipts: Merkle-Patricia proofs against their
 *      headers; every referenced transaction succeeded
 *   4. the registry: deployment by pinned creation code, constructor
 *      arguments, owner operations and their owner signatures
 *   5. the witness: calldata, event, witness id and signer signatures
 *   6. the validator history: chain recomputed, genesis pinned, each
 *      transition's vote and activation headers checked under the frozen
 *      rule; every evidence header sealed by its actual signing set
 *   7. each inclusion: anchor read from Ethereum (finalized), witness leaf
 *      and history leaf proven against its root, S9 against every earlier
 *      history-bearing anchor, time bounds. Packs 2.0 and 2.2: E(s) is the
 *      anchor contract's earlier anchors by id. Pack 2.3: E(s) is discovered
 *      from the event logs of every trusted history-bearing contract on the
 *      anchor's Ethereum chain, at the finalized block, in log order
 *      (ChainAnchorV2 and ChainAnchorV3 alike); ChainAnchorV3 members are
 *      checked through the history their events carry
 *   8. identity attestations
 *
 * The first failure ends verification. RPC trouble and unfinalized anchors
 * are `inconclusive`; everything else that fails is `invalid`.
 */

import Ajv from 'ajv';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils';
import { CanonicalizationError, canonicalize } from './canonical-json';
import { ed25519Verify } from './ed25519';
import packSchema from './schema/pack-schema.v2.json';
import packSchema22 from './schema/pack-schema.v2.2.json';
import packSchema23 from './schema/pack-schema.v2.3.json';
import packSchema24 from './schema/pack-schema.v2.4.json';
import { OwnerCustodyError, checkOwnerCustody, type OwnerCustody } from './owner-custody';
import type {
  AnchorRef,
  BesuHeader,
  Environment,
  HistoryEntry,
  Inclusion,
  Inclusion23,
  MerklePath,
  VerificationPack,
  VerificationPack22,
  VerificationPack23,
  VerificationPack24,
} from './pack-types';
import { EvidenceError, ProvenTransaction, proveTransaction } from './besu-evidence';
import { HeaderError, headerNumber, headerTimestamp } from './qbft';
import {
  HistoryError,
  chainHashes,
  checkHeaderHash,
  committedIndexAt,
  historyLeaf,
  signingSetAt,
  verifySealedBy,
  verifyTransition,
} from './validator-history';
import {
  Deployment,
  RegistryError,
  WitnessCall,
  decodeCreateWitness,
  decodeDeployment,
  decodeOwnerOp,
  deriveWitnessId,
  requireOwnerOpEvent,
  signedPayload,
  verifyOwnerSignature,
  witnessCreatedLogs,
} from './registry';
import {
  EthereumClient,
  EthereumRpcError,
  MerklePathError,
  OnChainAnchor,
  AnchorEvent,
  BlockTag,
  TOPICS,
  decodeAnchorEvent,
  walk,
  witnessLeafV2,
  witnessRecordCommitment,
} from './anchors';
import { AttestationError, SignerIdentity, checkIdentityAttestations } from './attestations';
import type { TrustConfig, TrustedAnchor } from './trust-config';
import type {
  InclusionFinding,
  OwnerOperationFinding,
  Position,
  SignerFinding,
  ValidatorSetFinding,
  VerificationResult,
  WitnessFinding,
} from './result-types';

export const METHODOLOGY_VERSION = '2.0';

/**
 * S3: an anchor written more than this long after its period ended is a
 * "late anchor" (MAX_LAG = 3 days, the bound ChainAnchorV3 enforces for
 * primaries).
 */
export const MAX_LAG_SECONDS = 3 * 86_400;
const PERIOD_SECONDS = 86_400;

export interface VerifyOptions {
  trust: TrustConfig;
  /** One client per Ethereum chain id the pack's anchors live on. */
  ethereum: ReadonlyMap<number, EthereumClient>;
}

class Stop extends Error {
  constructor(
    readonly kind: 'invalid' | 'inconclusive',
    message: string,
  ) {
    super(message);
  }
}

const invalid = (m: string) => new Stop('invalid', m);

const ajv = new Ajv({ allErrors: true, strict: true });
const validateShape = ajv.compile(packSchema);
const validateShape22 = ajv.compile(packSchema22);
const validateShape23 = ajv.compile(packSchema23);
const validateShape24 = ajv.compile(packSchema24);

type PackVersion = '2.0' | '2.2' | '2.3' | '2.4';

/**
 * Packs 2.3 and 2.4 name each inclusion's anchor entry by reference
 * (ChainAnchorV3 too) and take E(s) from the logs (SPEC.md §5.2); packs 2.0
 * and 2.2 name anchors by id. The one place that decides it.
 */
const namesAnchorEntries = (v: PackVersion): boolean => v === '2.3' || v === '2.4';

/** The two Ethereum networks Witnium uses, by chain id: a public fact, not trust. */
const ETHEREUM_NETWORKS: ReadonlyMap<number, string> = new Map([
  [1, 'Ethereum mainnet'],
  [11155111, 'Sepolia'],
]);

/** The network's name for an Ethereum chain id; null for any chain id not in the table. */
export function ethereumNetwork(chainId: number): string | null {
  return ETHEREUM_NETWORKS.get(chainId) ?? null;
}

/** Blocks per eth_getLogs request during E(s) discovery. */
export const LOG_RANGE = 10_000;

const V3_REF_KINDS = ['LEGACY_ANCHOR', 'LEGACY_ABSENT', 'V3_PRIMARY', 'V3_GAP', 'V3_CHECKPOINT_FIX'];

export const RESIDUAL_TRUST = [
  'An honest two-thirds of the Besu validators at the evidence height: the committed seals prove that a quorum signed these blocks, not that the blocks are the only ones they signed.',
  "Witnium's anchoring process recorded the validator-set transitions truthfully at anchor time; anyone holding the full chain can audit that afterwards.",
  'The Ethereum RPC you chose returned the true finalized state of the anchor contracts.',
  'The trust configuration you supplied: issuer and attester keys, the Besu genesis, the registry code pins and the anchor contracts.',
  'Key custody: whoever held a signing key could sign as it; the owner key authorizes signing keys.',
];

const KEY_CUSTODY_GENERIC = RESIDUAL_TRUST[RESIDUAL_TRUST.length - 1];

/** A verified sandbox result's first line (SPEC.md §4.0, §7). */
export const SANDBOX_LABEL = 'Witnium sandbox: test evidence, no evidentiary value.';

const SANDBOX_VALIDATOR =
  "The Witnium sandbox's single validator, operated by Witnium: the committed seals prove that it signed these blocks, not that they are the only ones it signed.";

/**
 * The residual trust of a verified result: the key-custody line for what
 * packs 2.2 to 2.4 attest (SPEC.md §4.6) and, for sandbox evidence, the
 * sandbox label first and the sandbox's single validator (SPEC.md §7).
 */
export function residualTrustFor(custody: OwnerCustody, environment: Environment): string[] {
  const line =
    custody.attestation === 'none'
      ? KEY_CUSTODY_GENERIC
      : custody.custody === 'vendor-managed'
        ? 'Witnium held the owner key (Witnium-attested): Witnium could have authorized the signing keys of this contract.'
        : 'Witnium declares that it did not receive the owner private key; this is not cryptographically provable. Owner operations lacking a valid owner signature are reported by this verifier.';
  const lines = [...RESIDUAL_TRUST.slice(0, -1), line];
  return environment === 'live' ? lines : [SANDBOX_LABEL, SANDBOX_VALIDATOR, ...lines.slice(1)];
}

/**
 * Step 1b (SPEC.md §4.0): the environment the pack claims against the one the
 * trust configuration is for. It runs before the issuer signature so the
 * reason names the likely problem; the claim is not authenticated yet, which
 * is why the reasons say "claims". A refusal only: nothing passes because of it.
 */
function bindEnvironment(packVersion: PackVersion, claimed: Environment, trusted: Environment): void {
  if (claimed === trusted) return;
  if (claimed === 'sandbox') {
    throw invalid(
      "the pack claims to be Witnium SANDBOX evidence (test evidence, no evidentiary value); this trust configuration is production's",
    );
  }
  throw invalid(
    packVersion === '2.4'
      ? 'the pack claims to be production evidence (environment live); this trust configuration is for the Witnium sandbox'
      : `pack ${packVersion} is production evidence; this trust configuration is for the Witnium sandbox`,
  );
}

function sha256Hex(s: string): string {
  return bytesToHex(sha256(utf8ToBytes(s)));
}

const posKey = (block: number, txIndex: number) => `${block}/${txIndex}`;
const before = (a: { blockNumber: number; txIndex: number }, b: { blockNumber: number; txIndex: number }) =>
  a.blockNumber < b.blockNumber || (a.blockNumber === b.blockNumber && a.txIndex < b.txIndex);

export async function verifyPack(pack: unknown, options: VerifyOptions): Promise<VerificationResult> {
  const result: VerificationResult = {
    verdict: 'invalid',
    reason: null,
    environment: null,
    witness: null,
    inclusions: [],
    provenUpperBound: null,
    earliestAuthenticated: null,
    identity: null,
    ownerCustody: null,
    residualTrust: RESIDUAL_TRUST,
  };
  try {
    await run(pack, options, result);
    result.verdict = 'verified';
    return result;
  } catch (e) {
    if (e instanceof Stop) {
      result.verdict = e.kind;
      result.reason = e.message;
      return result;
    }
    if (
      e instanceof EvidenceError ||
      e instanceof HeaderError ||
      e instanceof HistoryError ||
      e instanceof RegistryError ||
      e instanceof AttestationError ||
      e instanceof MerklePathError
    ) {
      result.verdict = 'invalid';
      result.reason = e.message;
      return result;
    }
    if (e instanceof EthereumRpcError) {
      result.verdict = 'inconclusive';
      result.reason = `Ethereum RPC: ${e.message}`;
      return result;
    }
    // Anything else was thrown while decoding pack content (a malformed
    // value that passed the schema): the pack does not establish its claim.
    result.verdict = 'invalid';
    result.reason = `the pack's evidence could not be processed: ${(e as Error).message}`;
    return result;
  }
}

async function run(raw: unknown, options: VerifyOptions, result: VerificationResult): Promise<void> {
  const { trust } = options;

  // ── 1. shape, issuer, methodology ───────────────────────────────────
  // Exact versions. 2.1 named ChainAnchorV3 entries of whole UTC days; it
  // was never issued, and that contract was replaced before deployment.
  const version = raw !== null && typeof raw === 'object' ? (raw as { packVersion?: unknown }).packVersion : undefined;
  if (version === '2.1') {
    throw invalid('pack 2.1 is not accepted: it was never issued; ChainAnchorV3 inclusions are pack 2.3');
  }
  const [validate, schemaName] =
    version === '2.4'
      ? [validateShape24, 'v2.4']
      : version === '2.3'
        ? [validateShape23, 'v2.3']
        : version === '2.2'
          ? [validateShape22, 'v2.2']
          : [validateShape, 'v2'];
  if (!validate(raw)) {
    const errs = (validate.errors ?? []).slice(0, 5).map((e) => `${e.instancePath || '/'} ${e.message}`);
    throw invalid(`pack does not match pack-schema.${schemaName}: ${errs.join('; ')}`);
  }
  const pack = raw as unknown as VerificationPack | VerificationPack22 | VerificationPack23 | VerificationPack24;
  // Packs 2.0 to 2.3 are production evidence by definition; 2.4 states it.
  const claimed: Environment = pack.packVersion === '2.4' ? pack.environment : 'live';
  bindEnvironment(pack.packVersion, claimed, trust.environment);
  // Packs 2.0 and 2.2 name anchors by id; 2.3 and 2.4 by reference (ChainAnchorV3 too).
  const entryRefs = namesAnchorEntries(pack.packVersion);
  const anchorV2Inclusions = !entryRefs;
  const { issuer, ...body } = pack;
  let canonicalBody: string;
  try {
    canonicalBody = canonicalize(body);
  } catch (e) {
    if (e instanceof CanonicalizationError) throw invalid(`pack body has no RFC 8785 canonical form: ${e.message}`);
    throw e;
  }
  if (!trust.issuers.some((k) => k.publicKey === issuer.publicKey)) {
    throw invalid(`issuer key ${issuer.publicKey} is not in the trust configuration`);
  }
  if (issuer.canonicalBytesSha256 !== sha256Hex(canonicalBody)) {
    throw invalid('issuer.canonicalBytesSha256 does not match the pack body');
  }
  if (!ed25519Verify(new TextEncoder().encode(canonicalBody), issuer.signature, issuer.publicKey)) {
    throw invalid('the issuer signature does not verify');
  }
  result.environment = claimed;
  if (pack.methodology.statementVersion !== pack.packVersion) {
    throw invalid(`methodology version ${pack.methodology.statementVersion} is not ${pack.packVersion}`);
  }
  if (sha256Hex(pack.methodology.statement) !== pack.methodology.statementSha256) {
    throw invalid('methodology statementSha256 does not match the statement');
  }

  const w = pack.witness;
  if (w.besuChainId !== trust.besu.chainId) {
    throw invalid(`the pack is for Besu chain ${w.besuChainId}, the trust configuration pins ${trust.besu.chainId}`);
  }

  // ── 2. headers ──────────────────────────────────────────────────────
  const headers = new Map<number, BesuHeader>();
  let last = -1;
  for (const h of pack.evidence.headers) {
    const n = headerNumber(h);
    if (n <= last) throw invalid('evidence headers are not strictly ascending by number');
    last = n;
    checkHeaderHash(h);
    headers.set(n, h);
  }
  const usedHeaders = new Set<number>();
  const header = (n: number, why: string): BesuHeader => {
    const h = headers.get(n);
    if (!h) throw invalid(`the pack lacks block ${n} (${why})`);
    usedHeaders.add(n);
    return h;
  };

  // ── 3. transactions ─────────────────────────────────────────────────
  const txs: ProvenTransaction[] = [];
  let prev: { blockNumber: number; txIndex: number } | null = null;
  for (const ev of pack.evidence.transactions) {
    if (prev && !before(prev, ev)) throw invalid('evidence transactions are not strictly ordered by position');
    prev = ev;
    const tx = proveTransaction(header(ev.blockNumber, 'transaction evidence'), ev);
    if (!tx.succeeded) throw invalid(`transaction ${posKey(ev.blockNumber, ev.txIndex)} failed on chain`);
    txs.push(tx);
  }

  // ── 4. registry ─────────────────────────────────────────────────────
  const contract = w.contractAddress;
  const deployments = txs.filter((t) => t.to === null);
  if (deployments.length !== 1 || deployments[0].createdAddress !== contract) {
    throw invalid(`the pack must carry exactly one transaction, the deployment of ${contract}, that creates a contract`);
  }
  const deploymentTx = deployments[0];
  const deployment: Deployment = decodeDeployment(deploymentTx, trust.registryCode, w.registryVersion);
  const deployLog = (t: ProvenTransaction): number | null => {
    // v3+ constructors emit SigningKeyAdded(initialKey, 0); v2 emits nothing.
    if (deployment.initialSigningKey === null) return null;
    return requireOwnerOpEvent(
      { kind: 'add-signing-key', key: deployment.initialSigningKey, nonce: 0, signature: '' },
      contract,
      t,
    );
  };
  const deployedAt: Position = {
    block: deploymentTx.blockNumber,
    txIndex: deploymentTx.txIndex,
    logIndex: deployLog(deploymentTx),
  };

  const creationTx = txs.find((t) => t.blockNumber === w.creationBlock && t.txIndex === w.creationTxIndex);
  if (!creationTx) throw invalid('the pack lacks the witness creation transaction');
  for (const t of txs) {
    if (t === deploymentTx) continue;
    if (t.to !== contract) throw invalid(`transaction ${posKey(t.blockNumber, t.txIndex)} does not call the registry`);
  }
  if (!before(deploymentTx, creationTx)) throw invalid('the witness was created before its registry was deployed');

  const ownerOps: OwnerOperationFinding[] = [];
  const active = new Set<string>();
  const authorized = new Map<string, SignerFinding>();
  if (deployment.initialSigningKey !== null) {
    active.add(deployment.initialSigningKey);
    authorized.set(deployment.initialSigningKey, {
      pubKey: deployment.initialSigningKey,
      authorization: 'constructor',
      addedAt: deployedAt,
      ownerSignatureSpelling: null,
    });
  }
  let expectedNonce = 1;
  for (const t of txs) {
    if (t === deploymentTx || t === creationTx) continue;
    if (deployment.ownerKey === null) throw invalid('a v2 registry has no owner operations');
    const op = decodeOwnerOp(t.data);
    if (!op) throw invalid(`transaction ${posKey(t.blockNumber, t.txIndex)} is neither an owner operation nor the witness creation`);
    if (!before(deploymentTx, t) || !before(t, creationTx)) {
      throw invalid(`owner operation nonce ${op.nonce} is not between the deployment and the witness creation`);
    }
    if (op.nonce !== expectedNonce) {
      throw invalid(`owner operations are not consecutive: expected nonce ${expectedNonce}, found ${op.nonce}`);
    }
    expectedNonce += 1;
    const logIndex = requireOwnerOpEvent(op, contract, t);
    const spelling = verifyOwnerSignature(op, contract, deployment.ownerKey);
    const at = { block: t.blockNumber, txIndex: t.txIndex, logIndex };
    ownerOps.push({ kind: op.kind, nonce: op.nonce, key: op.key, at, ownerSigned: spelling !== null });
    if (op.kind === 'add-signing-key') {
      active.add(op.key!);
      if (spelling !== null) {
        authorized.set(op.key!, {
          pubKey: op.key!,
          authorization: 'owner-signed-add',
          addedAt: at,
          ownerSignatureSpelling: spelling,
        });
      }
    } else if (op.kind === 'revoke-signing-key') {
      // The registry enforces revocations whoever signed them.
      active.delete(op.key!);
    }
  }

  // ── 5. witness ──────────────────────────────────────────────────────
  const creationHeader = header(creationTx.blockNumber, 'witness creation');
  const blockTime = headerTimestamp(creationHeader);
  let call: WitnessCall;
  try {
    call = decodeCreateWitness(w.registryVersion, creationTx.data);
  } catch (e) {
    throw invalid((e as Error).message);
  }
  const id = w.witnessId.slice(2);
  const logs = witnessCreatedLogs(w.registryVersion, contract, creationTx).filter((l) => l.witnessId === id);
  if (logs.length !== 1) throw invalid(`the creation receipt has ${logs.length} WitnessCreated events for ${w.witnessId}`);
  if (logs[0].dataId !== call.dataId) throw invalid('the WitnessCreated dataId differs from the calldata');

  let unsignedFields: string[] = [];
  const signers: SignerFinding[] = [];
  if (w.registryVersion === 2) {
    if (call.witnessId !== id) throw invalid('the v2 calldata witnessId differs from the pack');
  } else {
    const version = w.registryVersion;
    if (version === 3) {
      if (call.witnessId !== id) throw invalid('the v3 calldata witnessId differs from the pack');
      if (deriveWitnessId(3, call, blockTime) !== id) {
        throw invalid(
          'the v3 witness id is not sha256(dataId ‖ timestamp ‖ nonce [‖ previousWitnessId]) of the lowercase calldata hex; it was possibly derived from a mixed-case spelling that the chain does not record',
        );
      }
    } else {
      if (logs[0].timestamp !== blockTime) throw invalid('the WitnessCreated timestamp is not the block time');
      if (deriveWitnessId(version, call, blockTime) !== id) {
        throw invalid('the witness id does not derive from the calldata and the block time');
      }
    }
    const payload = signedPayload(version, call, id);
    unsignedFields = payload.unsignedFields;
    const bytes = new TextEncoder().encode(payload.bytes);
    for (const s of call.signers) {
      if (!active.has(s.pubKey)) {
        throw invalid(`signer ${s.pubKey} is not an active signing key at the witness creation`);
      }
      const auth = authorized.get(s.pubKey);
      if (!auth) {
        throw invalid(`signer ${s.pubKey} was added to the registry without a valid owner signature`);
      }
      if (!ed25519Verify(bytes, s.signature, s.pubKey)) {
        throw invalid(`the signature of ${s.pubKey} does not verify over the reconstructed v${version} payload`);
      }
      signers.push(auth);
    }
    if (call.signers.length === 0) throw invalid('the witness has no signers');
  }

  // ── 6. validator history and seals ──────────────────────────────────
  const history = pack.validatorHistory;
  const chained = chainHashes(history);
  const genesis = history[0];
  if (
    genesis.activationHeaderHash !== trust.besu.genesisHash ||
    genesis.validators.length !== trust.besu.genesisValidators.length ||
    genesis.validators.some((v, i) => v !== trust.besu.genesisValidators[i])
  ) {
    throw invalid('validator history entry 0 differs from the pinned genesis');
  }
  for (let i = 1; i < history.length; i++) {
    const t = history[i] as Exclude<HistoryEntry, { index: 0 }>;
    verifyTransition(
      history,
      i,
      header(t.voteHeight, `history entry ${i} vote`),
      header(t.activationHeight, `history entry ${i} activation`),
    );
  }
  const evidenceHeights = [...new Set(txs.map((t) => t.blockNumber))];
  for (const n of evidenceHeights) {
    verifySealedBy(header(n, 'evidence'), signingSetAt(history, n));
  }
  const checkAllHeadersUsed = () => {
    for (const n of headers.keys()) {
      if (!usedHeaders.has(n)) throw invalid(`block ${n} is in the pack but not referenced`);
    }
  };
  // Pack 2.3: a legacy supplement's checkpoint header is referenced by its
  // inclusion (§5.2), so the check waits until the inclusions are verified.
  if (anchorV2Inclusions) checkAllHeadersUsed();

  const witness: WitnessFinding = {
    contractAddress: contract,
    registryVersion: w.registryVersion,
    capability: w.registryVersion === 2 ? 'existence-and-inclusion' : 'full',
    witnessId: id,
    dataId: call.dataId,
    besuBlockNumber: creationTx.blockNumber,
    besuBlockHash: creationHeader.hash.toLowerCase(),
    besuBlockTime: blockTime,
    transactionHash: creationTx.hash,
    previousWitnessId: call.previousWitnessId,
    metadataCommitment: call.metadataCommitment,
    revealAfter: call.revealAfter,
    drandRound: call.drandRound,
    recordedTimestamp: call.recordedTimestamp,
    userTimestamp: w.registryVersion >= 4 ? call.userTimestamp : null,
    unsignedFields,
    signers,
    registry: {
      contractId: deployment.contractId,
      authorizedWallet: deployment.authorizedWallet,
      ownerKey: deployment.ownerKey,
      deployedAt,
      deploymentTransactionHash: deploymentTx.hash,
    },
    ownerOperations: ownerOps,
  };
  result.witness = witness;

  // ── 7. inclusions ───────────────────────────────────────────────────
  if (pack.inclusions.length === 0) throw invalid('the pack carries no anchor inclusion');
  const ctx: InclusionContext = {
    options,
    packVersion: pack.packVersion,
    history,
    chained,
    witness,
    call,
    maxEvidenceHeight: Math.max(...evidenceHeights),
    header,
    snapshots: new Map(),
  };
  const seenInclusions = new Set<string>();
  for (const inc of pack.inclusions) {
    const ref: AnchorRef =
      entryRefs
        ? (inc as Inclusion23).anchor
        : { kind: 'chain-anchor-v2', anchorId: (inc as Inclusion).anchorId };
    const key = `${inc.ethereumChainId}:${refKey(inc.anchorContract, ref)}`;
    if (seenInclusions.has(key)) throw invalid(`inclusion ${key} appears twice`);
    seenInclusions.add(key);
    result.inclusions.push(
      entryRefs
        ? await verifyInclusion23(inc as Inclusion23, ctx)
        : await verifyInclusion(inc as Inclusion, ctx),
    );
  }
  if (entryRefs) checkAllHeadersUsed();
  // Earliest Ethereum time first. Ties: packs 2.0 and 2.2 by anchor id, as
  // before; packs 2.3 and 2.4 by chain, contract and entry, so the pack's order never decides.
  const tieKey = (i: InclusionFinding) => `${i.ethereumChainId}:${refKey(i.anchorContract, i.anchor)}`;
  const byTime = [...result.inclusions].sort((a, b) =>
    a.ethereumTime !== b.ethereumTime
      ? a.ethereumTime - b.ethereumTime
      : anchorV2Inclusions
        ? a.anchorId! - b.anchorId!
        : tieKey(a) < tieKey(b)
          ? -1
          : tieKey(a) > tieKey(b)
            ? 1
            : 0,
  );
  const earliest = byTime[0];
  const firstAuth = byTime.find((i) => i.validatorSet.status === 'authenticated');
  const other = firstAuth && firstAuth !== earliest ? firstAuth : null;
  if (anchorV2Inclusions) {
    // Pack 2.0/2.2 inclusions always name a v1/V2 anchor id.
    result.provenUpperBound = {
      ethereumTime: earliest.ethereumTime,
      ethereumChainId: earliest.ethereumChainId,
      anchorContract: earliest.anchorContract,
      anchorId: earliest.anchorId!,
    };
    result.earliestAuthenticated = other ? { ethereumTime: other.ethereumTime, anchorId: other.anchorId! } : null;
  } else {
    result.provenUpperBound = {
      ethereumTime: earliest.ethereumTime,
      ethereumChainId: earliest.ethereumChainId,
      anchorContract: earliest.anchorContract,
      anchorId: earliest.anchorId,
      anchor: earliest.anchor,
    };
    result.earliestAuthenticated = other
      ? { ethereumTime: other.ethereumTime, anchorId: other.anchorId, anchor: other.anchor }
      : null;
  }

  // ── 8. owner custody (packs 2.2 to 2.4), before the identity early return
  if (pack.packVersion !== '2.0') {
    try {
      result.ownerCustody = checkOwnerCustody(
        pack.ownerCustodyAttestation,
        {
          registryVersion: w.registryVersion,
          contract,
          deployedOwnerKey: deployment.ownerKey,
          deploymentBlock: deploymentTx.blockNumber,
          witnessBlock: creationTx.blockNumber,
        },
        trust.identityAttesters,
      );
    } catch (e) {
      if (e instanceof OwnerCustodyError) throw invalid(e.message);
      throw e;
    }
  } else {
    result.ownerCustody = { attestation: 'none' };
  }
  result.residualTrust = residualTrustFor(result.ownerCustody, claimed);

  // ── 9. identity ─────────────────────────────────────────────────────
  if (pack.identityAttestations === null) {
    result.identity = { included: false };
    return;
  }
  const signersIdentity: SignerIdentity[] = checkIdentityAttestations(
    pack.identityAttestations,
    call.signers.map((s) => s.pubKey),
    contract,
    creationTx.blockNumber,
    trust.identityAttesters,
  );
  result.identity = { included: true, signers: signersIdentity };
}

interface InclusionContext {
  options: VerifyOptions;
  packVersion: PackVersion;
  history: HistoryEntry[];
  chained: string[];
  witness: WitnessFinding;
  call: WitnessCall;
  maxEvidenceHeight: number;
  /** A pack header by number, marking it referenced (fails if absent). */
  header: (n: number, why: string) => BesuHeader;
  /** Pack 2.3: one finalized snapshot per Ethereum chain, once per verification. */
  snapshots: Map<number, Promise<ChainSnapshot>>;
}

/**
 * Pack 2.3: one finalized block per Ethereum chain. Every read of that
 * chain (anchor state and the logs E(s) is discovered from) is made at
 * this block, so finality advancing during verification cannot make state
 * and logs disagree.
 */
interface ChainSnapshot {
  block: number;
  anchors: HistoryAnchor[];
}

/** A history-bearing anchor found in the logs (S9.1). */
interface HistoryAnchor {
  contract: string;
  ref: AnchorRef;
  key: string;
  root: string;
  /** Its committed checkpoint: the history leaf's height (S6). */
  checkpoint: number;
  checkpointHash: string;
  /** ChainAnchorV2 events carry createdAt; ChainAnchorV3 time is its block's. */
  createdAt: number | null;
  /** ChainAnchorV3: the history head and index the contract proved in its root. */
  history: AnchorEvent['history'];
  /** ChainAnchorV3 supplements: the reference as recorded in its event. */
  supplementRef: AnchorEvent['supplementRef'];
  blockNumber: number;
  transactionIndex: number;
  logIndex: number;
}

const DAY = 86_400;
const hourOf = (s: number) => new Date(s * 1000).toISOString().slice(0, 13) + ':00Z';

/** The identity of an anchor entry on one contract. */
function refKey(contract: string, r: AnchorRef): string {
  if (r.kind === 'chain-anchor-v3') {
    const entry = r.entry === 'primary' ? 'primary' : `supplement-${r.entry.supplementIndex}`;
    return `${contract}:v3:${r.periodStart}:${entry}`;
  }
  return `${contract}:${r.kind}:${r.anchorId}`;
}

export function describeRef(r: AnchorRef): string {
  if (r.kind !== 'chain-anchor-v3') return `anchor ${r.anchorId}`;
  return r.entry === 'primary'
    ? `the ChainAnchorV3 primary starting ${hourOf(r.periodStart)}`
    : `ChainAnchorV3 supplement ${r.entry.supplementIndex} of the entry starting ${hourOf(r.periodStart)}`;
}

/**
 * S9.1: every history-bearing anchor on `chainId`, discovered from the
 * trusted contracts' event logs from their fromBlock to the finalized
 * block, ordered by (block, transaction index, log index). Never from the
 * pack. ChainAnchorV2 anchors count from historyFromAnchorId; every
 * ChainAnchorV3 primary and supplement counts (a gap carries no history).
 */
async function discoverHistoryAnchors(
  trust: TrustConfig,
  client: EthereumClient,
  chainId: number,
): Promise<ChainSnapshot> {
  const finalized = await client.finalizedBlockNumber();
  const out: HistoryAnchor[] = [];
  for (const t of trust.anchors) {
    if (t.chainId !== chainId || t.fromBlock === null) continue;
    const topics: Array<string | string[]> =
      t.kind === 'chain-anchor-v3' ? [[TOPICS.primaryAnchored, TOPICS.supplementAnchored]] : [TOPICS.anchorCreated];
    for (let from = t.fromBlock; from <= finalized; from += LOG_RANGE) {
      const to = Math.min(finalized, from + LOG_RANGE - 1);
      for (const log of await client.getLogs({ address: t.contract, topics, fromBlock: from, toBlock: to })) {
        const e = decodeAnchorEvent(log);
        if (e.kind !== t.kind) {
          throw invalid(`the trusted ${t.kind} contract ${t.contract} emitted a ${e.kind} event`);
        }
        let ref: AnchorRef;
        if (e.kind === 'chain-anchor-v2') {
          if (e.anchorId! < t.historyFromAnchorId!) continue;
          ref = { kind: 'chain-anchor-v2', anchorId: e.anchorId! };
        } else {
          ref = {
            kind: 'chain-anchor-v3',
            periodStart: e.periodStart!,
            entry: e.supplementIndex === null ? 'primary' : { supplementIndex: e.supplementIndex },
          };
        }
        out.push({
          contract: t.contract,
          ref,
          key: refKey(t.contract, ref),
          root: e.root,
          checkpoint: e.checkpoint,
          checkpointHash: e.checkpointHash,
          createdAt: e.createdAt,
          history: e.history,
          supplementRef: e.supplementRef,
          blockNumber: log.blockNumber,
          transactionIndex: log.transactionIndex,
          logIndex: log.logIndex,
        });
      }
    }
  }
  out.sort(
    (a, b) => a.blockNumber - b.blockNumber || a.transactionIndex - b.transactionIndex || a.logIndex - b.logIndex,
  );
  const keys = new Set<string>();
  for (const a of out) {
    if (keys.has(a.key)) throw invalid(`the anchor logs on chain ${chainId} name ${a.key} twice`);
    keys.add(a.key);
  }
  return { block: finalized, anchors: out };
}

/** The chain's snapshot, discovered once per verification. */
function snapshotOf(ctx: InclusionContext, client: EthereumClient, chainId: number): Promise<ChainSnapshot> {
  let s = ctx.snapshots.get(chainId);
  if (!s) {
    s = discoverHistoryAnchors(ctx.options.trust, client, chainId);
    // Settle the cached promise's rejection here; each caller still awaits it.
    s.catch(() => undefined);
    ctx.snapshots.set(chainId, s);
  }
  return s;
}

/** S7 and S9.3: the validator-set result for evidence up to E. */
function validatorSetFor(
  E: number,
  h: number,
  anchorTime: number,
  priors: Array<{ h: number; time: () => Promise<number>; label: string }>,
): Promise<ValidatorSetFinding> {
  if (E > h) {
    return Promise.resolve({
      status: 'not-authenticated',
      reason: `the evidence reaches block ${E}, above the anchor's history height ${h} (S7)`,
    });
  }
  if (priors.length === 0) {
    return Promise.resolve({
      status: 'authenticated',
      detail: 'validator history first committed by this anchor',
      asOfEthereumTime: anchorTime,
    });
  }
  const H = Math.max(...priors.map((p) => p.h));
  if (E <= H) {
    const aE = priors.find((p) => p.h >= E)!;
    return aE.time().then((t) => ({
      status: 'authenticated' as const,
      detail: `validator history corroborated by ${aE.label}`,
      asOfEthereumTime: t,
    }));
  }
  return Promise.resolve({
    status: 'authenticated',
    detail: `validator transitions after block ${H} first committed by this anchor`,
    asOfEthereumTime: anchorTime,
  });
}

/** At most this many anchor reads in flight against one RPC. */
const RPC_CONCURRENCY = 8;

async function mapLimited<T, R>(items: readonly T[], limit: number, f: (item: T, index: number) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await f(items[i], i);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return out;
}

async function readAnchor(client: EthereumClient, contract: string, id: number): Promise<OnChainAnchor> {
  const finalized = await client.getAnchor(contract, id, 'finalized');
  if (finalized) return finalized;
  if (await client.getAnchor(contract, id, 'latest')) {
    throw new Stop('inconclusive', `anchor ${id} on ${contract} is not finalized yet`);
  }
  throw invalid(`anchor ${id} does not exist on ${contract}`);
}

function historyLeafAt(ctx: InclusionContext, h: number): string {
  const n = committedIndexAt(ctx.history, h);
  return historyLeaf(ctx.chained[n], n, h);
}

async function verifyInclusion(inc: Inclusion, ctx: InclusionContext): Promise<InclusionFinding> {
  const label = `inclusion in anchor ${inc.anchorId} on ${inc.anchorContract} (chain ${inc.ethereumChainId})`;
  const trusted: TrustedAnchor | undefined = ctx.options.trust.anchors.find(
    (a) => a.chainId === inc.ethereumChainId && a.contract === inc.anchorContract,
  );
  if (!trusted) throw invalid(`${label}: the anchor contract is not in the trust configuration`);
  if (trusted.kind === 'chain-anchor-v3') {
    throw invalid(`${label}: ChainAnchorV3 inclusions need pack 2.3`);
  }
  const client = ctx.options.ethereum.get(inc.ethereumChainId);
  if (!client) throw new Stop('inconclusive', `${label}: no Ethereum RPC configured for chain ${inc.ethereumChainId}`);
  const chainId = await client.chainId();
  if (chainId !== inc.ethereumChainId) {
    throw new Stop('inconclusive', `${label}: the Ethereum RPC serves chain ${chainId}`);
  }
  if (trusted.kind === 'chain-anchor-v2') {
    const format = await client.leafFormat(trusted.contract);
    if (format !== 'witnium-anchor-v2') throw invalid(`${label}: leafFormat() is "${format}"`);
  }
  const anchor = await readAnchor(client, trusted.contract, inc.anchorId);
  const w = ctx.witness;
  const notes: string[] = [];

  // Witness leaf.
  const format = trusted.kind === 'chain-anchor-v1' ? 'v1' : 'v2';
  const leaf =
    format === 'v1'
      ? '0x' + w.witnessId
      : witnessLeafV2(
          w.witnessId,
          witnessRecordCommitment({
            contract: w.contractAddress,
            registryVersion: w.registryVersion,
            signers: ctx.call.signers.map((s) => s.pubKey),
            metadataCommitment: ctx.call.metadataCommitment,
            revealAfter: ctx.call.revealAfter,
          }),
        );
  if (walk(format, leaf, inc.witnessProof) !== anchor.merkleRoot) {
    throw invalid(`${label}: the witness leaf does not prove against the anchored root`);
  }

  // Time (S1–S4).
  const t = w.besuBlockTime;
  if (t > anchor.createdAt) {
    throw invalid(`${label}: the witness block time ${t} is after the anchor's Ethereum time ${anchor.createdAt}`);
  }
  const inPeriod =
    format === 'v2' ? anchor.periodStart <= t && t < anchor.periodEnd : anchor.periodStart <= t && t <= anchor.periodEnd;
  if (!inPeriod) {
    if (format === 'v2') {
      throw invalid(`${label}: the witness block time ${t} is outside the anchored period`);
    }
    notes.push('legacy v1 anchor: the witness block time is outside the period the anchor names; only its Ethereum time bounds the witness');
  }
  if (anchor.periodEnd > anchor.createdAt) notes.push('the anchor was written before its period ended');
  const oneDay = anchor.periodEnd - anchor.periodStart === PERIOD_SECONDS && anchor.periodStart % PERIOD_SECONDS === 0;
  if (!oneDay) notes.push('the anchor names a period that is not one UTC day');

  // Validator history (S6–S9).
  let validatorSet: ValidatorSetFinding;
  const from = trusted.historyFromAnchorId;
  const bearsHistory = from !== null && inc.anchorId >= from;
  if (!bearsHistory) {
    if (inc.historyProof !== null || inc.priorHistoryProofs.length > 0) {
      throw invalid(`${label}: this anchor carries no history leaf, but the pack supplies history proofs`);
    }
    validatorSet = {
      status: 'not-authenticated',
      reason: 'the anchor carries no validator-history leaf (anchored before the history scheme)',
    };
  } else {
    if (inc.historyProof === null) throw invalid(`${label}: the history-leaf proof is missing`);
    const h = anchor.besuBlockNumber;
    if (walk('v2', historyLeafAt(ctx, h), inc.historyProof) !== anchor.merkleRoot) {
      throw invalid(`${label}: the validator history does not match the anchor's history leaf (S9)`);
    }
    const expected = inc.anchorId - from;
    if (inc.priorHistoryProofs.length !== expected) {
      throw invalid(`${label}: S9 needs the history leaves of all ${expected} earlier history-bearing anchors`);
    }
    const client2 = client;
    const priors = await mapLimited(
      inc.priorHistoryProofs,
      RPC_CONCURRENCY,
      async (p, i) => {
        if (p.anchorId !== from + i) throw invalid(`${label}: earlier history proofs are not anchors ${from}…${inc.anchorId - 1} in order`);
        const a = await readAnchor(client2, trusted.contract, p.anchorId);
        if (walk('v2', historyLeafAt(ctx, a.besuBlockNumber), p) !== a.merkleRoot) {
          throw invalid(`${label}: anchor ${p.anchorId}'s history leaf is not a complete prefix of the validator history (S9)`);
        }
        return { id: p.anchorId, h: a.besuBlockNumber, time: a.createdAt };
      },
    );
    validatorSet = await validatorSetFor(
      ctx.maxEvidenceHeight,
      h,
      anchor.createdAt,
      priors.map((p) => ({ h: p.h, time: () => Promise.resolve(p.time), label: `anchor ${p.id}` })),
    );
    const others = ctx.options.trust.anchors.filter(
      (a) => a.chainId === inc.ethereumChainId && a.fromBlock !== null && a.contract !== trusted.contract,
    );
    if (others.length > 0) {
      notes.push(
        `pack ${ctx.packVersion}: S9 was checked against this contract’s earlier anchors only; the chain has other history-bearing anchor contracts, which a pack 2.3 also checks`,
      );
    }
  }

  return {
    ethereumChainId: inc.ethereumChainId,
    network: ethereumNetwork(inc.ethereumChainId),
    anchorContract: inc.anchorContract,
    kind: trusted.kind,
    anchor: { kind: trusted.kind, anchorId: inc.anchorId },
    anchorId: inc.anchorId,
    supplementRefKind: null,
    ethereumTime: anchor.createdAt,
    periodStart: anchor.periodStart,
    periodEnd: anchor.periodEnd,
    besuCheckpoint: anchor.besuBlockNumber,
    lagSeconds: anchor.createdAt - anchor.periodEnd,
    // Late when the anchor came more than MAX_LAG after its period, or more
    // than MAX_LAG + 1 day after the witness (which also covers periods
    // that are not one day, or that the witness lies outside of).
    lateAnchor:
      anchor.createdAt - anchor.periodEnd > MAX_LAG_SECONDS ||
      anchor.createdAt - t > MAX_LAG_SECONDS + PERIOD_SECONDS,
    corroborationWindowSeconds: anchor.createdAt - t,
    validatorSet,
    notes,
  };
}

/** The anchored values of the entry an inclusion names, read at the chain's snapshot block. */
interface AnchoredEntry {
  root: string;
  /** Its committed checkpoint: the history leaf's height (S6). */
  checkpoint: number;
  checkpointHash: string;
  periodStart: number;
  periodEnd: number;
  createdAt: number;
  bearsHistory: boolean;
  /** S3: MAX_LAG for this anchor (ChainAnchorV3: the contract's). */
  maxLag: number;
  /** ChainAnchorV3 supplements: the reference kind index; null otherwise. */
  supplementRefKind: number | null;
  notes: string[];
}

/** Absent at the snapshot: present at `latest` is inconclusive, else invalid. */
async function absent(label: string, presentAtLatest: () => Promise<boolean>, what: string): Promise<never> {
  if (await presentAtLatest()) throw new Stop('inconclusive', `${label}: not finalized yet`);
  throw invalid(`${label}: ${what}`);
}

async function readAnchorAt(client: EthereumClient, contract: string, id: number, at: BlockTag, label: string) {
  const a = await client.getAnchor(contract, id, at);
  if (a) return a;
  return absent(label, async () => (await client.getAnchor(contract, id, 'latest')) !== null, `anchor ${id} does not exist on ${contract}`);
}

async function readEntry23(
  client: EthereumClient,
  trusted: TrustedAnchor,
  ref: AnchorRef,
  at: number,
  label: string,
): Promise<AnchoredEntry> {
  if (ref.kind !== 'chain-anchor-v3') {
    const a = await readAnchorAt(client, trusted.contract, ref.anchorId, at, label);
    return {
      root: a.merkleRoot,
      checkpoint: a.besuBlockNumber,
      checkpointHash: a.besuBlockHash,
      periodStart: a.periodStart,
      periodEnd: a.periodEnd,
      createdAt: a.createdAt,
      bearsHistory:
        ref.kind === 'chain-anchor-v2' && trusted.historyFromAnchorId !== null && ref.anchorId >= trusted.historyFromAnchorId,
      maxLag: MAX_LAG_SECONDS,
      supplementRefKind: null,
      notes: [],
    };
  }
  const contract = trusted.contract;
  const maxLag = await client.v3MaxLag(contract, at);
  if (ref.entry === 'primary') {
    const p = await client.v3Primary(contract, ref.periodStart, at);
    if (p.kind === 0) {
      return absent(
        label,
        async () => (await client.v3Primary(contract, ref.periodStart, 'latest')).kind !== 0,
        `the period has no primary entry on ${contract}`,
      );
    }
    if (p.kind === 2) throw invalid(`${label}: the period is a gap; a gap anchors nothing`);
    const notes: string[] = [];
    if (p.effCpNumber !== p.cpNumber || p.effCpHash !== p.cpHash) {
      notes.push(
        `checkpoint corrected: the period's effective checkpoint is block ${p.effCpNumber}; this primary's history leaf is at its anchored checkpoint ${p.cpNumber}`,
      );
    }
    return {
      root: p.root,
      checkpoint: p.cpNumber,
      checkpointHash: p.cpHash,
      periodStart: ref.periodStart,
      periodEnd: p.periodEnd,
      createdAt: p.createdAt,
      bearsHistory: true,
      maxLag,
      supplementRefKind: null,
      notes,
    };
  }
  const index = ref.entry.supplementIndex;
  const s = await client.v3Supplement(contract, ref.periodStart, index, at);
  if (!s) {
    return absent(
      label,
      async () => (await client.v3Supplement(contract, ref.periodStart, index, 'latest')) !== null,
      `there is no such supplement on ${contract}`,
    );
  }
  const refKind = V3_REF_KINDS[s.refKind];
  if (refKind === undefined) throw invalid(`${label}: unknown supplement reference kind ${s.refKind}`);
  // A legacy supplement covers its UTC day; a V3 one its entry, whose end
  // the contract stored.
  let periodEnd: number;
  if (refKind === 'LEGACY_ANCHOR' || refKind === 'LEGACY_ABSENT') {
    periodEnd = ref.periodStart + DAY;
  } else {
    const p = await client.v3Primary(contract, ref.periodStart, at);
    if (p.kind === 0) throw invalid(`${label}: no entry starts at ${ref.periodStart} on ${contract}, which the supplement names`);
    periodEnd = p.periodEnd;
  }
  return {
    root: s.root,
    checkpoint: s.cpNumber,
    checkpointHash: s.cpHash,
    periodStart: ref.periodStart,
    periodEnd,
    createdAt: s.createdAt,
    bearsHistory: true,
    maxLag,
    supplementRefKind: s.refKind,
    notes: [
      `ChainAnchorV3 supplement (${refKind}): self-dated; it proves the witness no earlier than its own Ethereum time and never upgrades an earlier inclusion (S2, S8)`,
    ],
  };
}

/**
 * S6 for a legacy supplement (LEGACY_ANCHOR, LEGACY_ABSENT; SPEC.md
 * §5.2): its checkpoint header must be in the pack, match the anchored
 * hash and be sealed by its signing set; a LEGACY_ANCHOR reference must name
 * a trusted legacy anchor contract and an anchor that exists there at that
 * chain's snapshot, for the same period, with the recorded root, and whose
 * checkpoint is not above the supplement's.
 */
async function checkLegacySupplement(
  ctx: InclusionContext,
  entry: AnchoredEntry,
  ref: NonNullable<AnchorEvent['supplementRef']>,
  label: string,
): Promise<string[]> {
  const header = ctx.header(entry.checkpoint, `${label}: the supplement's checkpoint`);
  if (header.hash.toLowerCase() !== entry.checkpointHash) {
    throw invalid(`${label}: the supplement's checkpoint block ${entry.checkpoint} is ${header.hash.toLowerCase()}, the supplement anchored ${entry.checkpointHash}`);
  }
  verifySealedBy(header, signingSetAt(ctx.history, entry.checkpoint));
  if (ref.refKind === 1) return ['LEGACY_ABSENT: no legacy anchor existed for this period, as the supplement records'];

  const trusted = ctx.options.trust.anchors.find((a) => a.chainId === ref.refChainId && a.contract === ref.refContract);
  if (!trusted || trusted.kind === 'chain-anchor-v3') {
    throw invalid(`${label}: it references ${ref.refContract} on chain ${ref.refChainId}, which is not a trusted legacy anchor contract`);
  }
  const client = ctx.options.ethereum.get(ref.refChainId);
  if (!client) throw new Stop('inconclusive', `${label}: no Ethereum RPC configured for chain ${ref.refChainId} (its legacy reference)`);
  const served = await client.chainId();
  if (served !== ref.refChainId) throw new Stop('inconclusive', `${label}: the Ethereum RPC for its legacy reference serves chain ${served}`);
  const snapshot = await snapshotOf(ctx, client, ref.refChainId);
  const legacyLabel = `${label}: its legacy reference, anchor ${ref.refAnchorId} on ${ref.refContract}`;
  const legacy = await readAnchorAt(client, ref.refContract, ref.refAnchorId, snapshot.block, legacyLabel);
  if (legacy.periodStart !== entry.periodStart) {
    throw invalid(`${legacyLabel}, is for period ${legacy.periodStart}, not ${entry.periodStart}`);
  }
  if (legacy.merkleRoot !== ref.refRoot) {
    throw invalid(`${legacyLabel}, has root ${legacy.merkleRoot}; the supplement recorded ${ref.refRoot}`);
  }
  if (entry.checkpoint < legacy.besuBlockNumber) {
    throw invalid(`${legacyLabel}, has checkpoint ${legacy.besuBlockNumber}, above the supplement's ${entry.checkpoint} (S6)`);
  }
  return [`LEGACY_ANCHOR: supplements anchor ${ref.refAnchorId} on ${ref.refContract} (chain ${ref.refChainId}), checked`];
}

/**
 * S9.2 for a ChainAnchorV3 anchor: the history head and index its event
 * carries (which the contract proved in its root, at its checkpoint) are the
 * complete prefix of the pack's validator history at that checkpoint.
 */
function committedHistoryMatches(ctx: InclusionContext, a: HistoryAnchor): boolean {
  const n = committedIndexAt(ctx.history, a.checkpoint);
  return a.history!.index === n && a.history!.head === ctx.chained[n];
}

/** Packs 2.3 and 2.4: one inclusion, with E(s) discovered from the logs (S9.1). */
async function verifyInclusion23(inc: Inclusion23, ctx: InclusionContext): Promise<InclusionFinding> {
  const ref = inc.anchor;
  const label = `inclusion in ${describeRef(ref)} on ${inc.anchorContract} (chain ${inc.ethereumChainId})`;
  const trusted = ctx.options.trust.anchors.find(
    (a) => a.chainId === inc.ethereumChainId && a.contract === inc.anchorContract,
  );
  if (!trusted) throw invalid(`${label}: the anchor contract is not in the trust configuration`);
  if (trusted.kind !== ref.kind) {
    throw invalid(`${label}: the trust configuration lists the contract as ${trusted.kind}, the pack names a ${ref.kind} entry`);
  }
  const client = ctx.options.ethereum.get(inc.ethereumChainId);
  if (!client) throw new Stop('inconclusive', `${label}: no Ethereum RPC configured for chain ${inc.ethereumChainId}`);
  const chainId = await client.chainId();
  if (chainId !== inc.ethereumChainId) {
    throw new Stop('inconclusive', `${label}: the Ethereum RPC serves chain ${chainId}`);
  }
  if (trusted.kind !== 'chain-anchor-v1') {
    const format = await client.leafFormat(trusted.contract);
    if (format !== 'witnium-anchor-v2') throw invalid(`${label}: leafFormat() is "${format}"`);
  }
  const snapshot = await snapshotOf(ctx, client, inc.ethereumChainId);
  const entry = await readEntry23(client, trusted, ref, snapshot.block, label);
  const w = ctx.witness;
  const notes = [...entry.notes];

  // Witness leaf.
  const format = trusted.kind === 'chain-anchor-v1' ? 'v1' : 'v2';
  const leaf =
    format === 'v1'
      ? '0x' + w.witnessId
      : witnessLeafV2(
          w.witnessId,
          witnessRecordCommitment({
            contract: w.contractAddress,
            registryVersion: w.registryVersion,
            signers: ctx.call.signers.map((s) => s.pubKey),
            metadataCommitment: ctx.call.metadataCommitment,
            revealAfter: ctx.call.revealAfter,
          }),
        );
  if (walk(format, leaf, inc.witnessProof) !== entry.root) {
    throw invalid(`${label}: the witness leaf does not prove against the anchored root`);
  }

  // Time (S1–S4). A ChainAnchorV3 entry's period is the one the contract
  // stored: 1 to 24 whole hours (SPEC.md §5.2).
  const t = w.besuBlockTime;
  if (t > entry.createdAt) {
    throw invalid(`${label}: the witness block time ${t} is after the anchor's Ethereum time ${entry.createdAt}`);
  }
  if (format === 'v2') {
    if (!(entry.periodStart <= t && t < entry.periodEnd)) {
      throw invalid(`${label}: the witness block time ${t} is outside the anchored period`);
    }
  } else if (!(entry.periodStart <= t && t <= entry.periodEnd)) {
    notes.push('legacy v1 anchor: the witness block time is outside the period the anchor names; only its Ethereum time bounds the witness');
  }
  if (entry.periodEnd > entry.createdAt) notes.push('the anchor was written before its period ended');
  if (ref.kind !== 'chain-anchor-v3') {
    const oneDay = entry.periodEnd - entry.periodStart === PERIOD_SECONDS && entry.periodStart % PERIOD_SECONDS === 0;
    if (!oneDay) notes.push('the anchor names a period that is not one UTC day');
  }

  // Validator history (S6–S9).
  let validatorSet: ValidatorSetFinding;
  if (!entry.bearsHistory) {
    if (inc.historyProof !== null || inc.priorHistoryProofs.length > 0) {
      throw invalid(`${label}: this anchor carries no history leaf, but the pack supplies history proofs`);
    }
    validatorSet = {
      status: 'not-authenticated',
      reason: 'the anchor carries no validator-history leaf (anchored before the history scheme)',
    };
  } else {
    const h = entry.checkpoint;
    const all = snapshot.anchors;
    const at = all.findIndex((a) => a.key === refKey(trusted.contract, ref));
    if (at < 0) {
      throw invalid(
        `${label}: its event is not among the logs of the trusted anchor contracts from their fromBlock to the finalized block ${snapshot.block}`,
      );
    }
    const own = all[at];
    if (own.root !== entry.root || own.checkpoint !== h || own.checkpointHash !== entry.checkpointHash) {
      throw invalid(`${label}: the anchor's event disagrees with the contract state`);
    }
    if (own.supplementRef && own.supplementRef.refKind !== entry.supplementRefKind) {
      throw invalid(`${label}: the supplement's event and state disagree about its reference kind`);
    }
    if (ref.kind === 'chain-anchor-v3') {
      // The contract proved the event's history leaf in the root; the pack
      // must commit the same history (no second leaf at the same height).
      if (inc.historyProof !== null) {
        throw invalid(`${label}: a ChainAnchorV3 entry's history is read from its event, but the pack supplies a history-leaf proof`);
      }
      if (!committedHistoryMatches(ctx, own)) {
        throw invalid(`${label}: the validator history does not match the history the anchor's event commits (S9)`);
      }
    } else {
      if (inc.historyProof === null) throw invalid(`${label}: the history-leaf proof is missing`);
      if (walk('v2', historyLeafAt(ctx, h), inc.historyProof) !== entry.root) {
        throw invalid(`${label}: the validator history does not match the anchor's history leaf (S9)`);
      }
    }
    if (own.supplementRef && (own.supplementRef.refKind === 0 || own.supplementRef.refKind === 1)) {
      notes.push(...(await checkLegacySupplement(ctx, entry, own.supplementRef, label)));
    }
    const expected = all.slice(0, at);
    const expectedV2 = expected.filter((a) => a.ref.kind !== 'chain-anchor-v3');
    if (inc.priorHistoryProofs.length !== expectedV2.length) {
      throw invalid(
        `${label}: S9 needs the history leaves of all ${expectedV2.length} earlier history-bearing ChainAnchorV2 anchors on chain ${inc.ethereumChainId}, the pack has ${inc.priorHistoryProofs.length}`,
      );
    }
    inc.priorHistoryProofs.forEach((p, i) => {
      const want = expectedV2[i];
      if (refKey(p.anchorContract, p.anchor) !== want.key) {
        throw invalid(
          `${label}: earlier history proof ${i} is ${describeRef(p.anchor)} on ${p.anchorContract}; the ChainAnchorV2 members of E(s) in log order have ${describeRef(want.ref)} on ${want.contract} there`,
        );
      }
      if (walk('v2', historyLeafAt(ctx, want.checkpoint), p as MerklePath) !== want.root) {
        throw invalid(
          `${label}: ${describeRef(want.ref)} on ${want.contract} has a history leaf that is not a complete prefix of the validator history (S9)`,
        );
      }
    });
    for (const a of expected) {
      if (a.ref.kind === 'chain-anchor-v3' && !committedHistoryMatches(ctx, a)) {
        throw invalid(
          `${label}: ${describeRef(a.ref)} on ${a.contract} committed a validator history that is not a complete prefix of the validator history (S9)`,
        );
      }
    }
    validatorSet = await validatorSetFor(
      ctx.maxEvidenceHeight,
      h,
      entry.createdAt,
      expected.map((a) => ({
        h: a.checkpoint,
        time: () => (a.createdAt !== null ? Promise.resolve(a.createdAt) : client.blockTimestamp(a.blockNumber)),
        label: `${describeRef(a.ref)} on ${a.contract}`,
      })),
    );
  }

  // S3: a ChainAnchorV3 entry is at most a day long, so the witness bound
  // is the entry's own length past MAX_LAG; v1/V2 anchors keep the UTC day.
  const periodLength = ref.kind === 'chain-anchor-v3' ? entry.periodEnd - entry.periodStart : PERIOD_SECONDS;
  return {
    ethereumChainId: inc.ethereumChainId,
    network: ethereumNetwork(inc.ethereumChainId),
    anchorContract: inc.anchorContract,
    kind: trusted.kind,
    anchor: ref,
    anchorId: ref.kind === 'chain-anchor-v3' ? null : ref.anchorId,
    supplementRefKind: entry.supplementRefKind === null ? null : V3_REF_KINDS[entry.supplementRefKind],
    ethereumTime: entry.createdAt,
    periodStart: entry.periodStart,
    periodEnd: entry.periodEnd,
    besuCheckpoint: entry.checkpoint,
    lagSeconds: entry.createdAt - entry.periodEnd,
    lateAnchor: entry.createdAt - entry.periodEnd > entry.maxLag || entry.createdAt - t > entry.maxLag + periodLength,
    corroborationWindowSeconds: entry.createdAt - t,
    validatorSet,
    notes,
  };
}
