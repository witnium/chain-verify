/**
 * The verification result in plain language: what was proven, how, and what it
 * rests on. Every value comes from the verifier's result or the reader's own
 * inputs; nothing is taken from the pack unverified.
 */
import {
  describeRef,
  ethereumNetwork,
  SANDBOX_LABEL,
  type InclusionFinding,
  type VerificationResult,
} from '@witnium/chain-verify';
import type { Outcome, Run } from './check.js';
import { suggestedHost, UNNAMED_ENDPOINT } from './endpoints.js';
import { h, type Child, type VNode } from './tree.js';

/** What build.mjs records of the build: the package, its release, the trust file and the source commit. */
export type Build = {
  name: string;
  version: string;
  release: string;
  sha256sums: string;
  trustSha256: string;
  commit: string;
};
type Context = { run: Run; build: Build; checkedAt: Date };
type Witness = NonNullable<VerificationResult['witness']>;

/** Unix seconds as `2026-12-02 07:00:23 UTC`: the same in every browser and locale. */
export const utc = (seconds: number) =>
  `${new Date(seconds * 1000).toISOString().slice(0, 19).replace('T', ' ')} UTC`;
const duration = (seconds: number) =>
  seconds < 7200
    ? `${Math.round(seconds / 60)} minutes`
    : `${(seconds / 3600).toFixed(1)} hours`;
const hex0x = (s: string) => (s.startsWith('0x') ? s : `0x${s}`);

/** The verifier's name for the network (Ethereum mainnet, Sepolia), else `Ethereum chain N`. */
export const chainName = (id: number) =>
  ethereumNetwork(id) ?? `Ethereum chain ${id}`;

/** What the verifier established about where the evidence comes from (SPEC.md §4.0). */
const ENVIRONMENT = {
  live: 'Witnium production (live).',
  sandbox: SANDBOX_LABEL,
} as const;
const environmentShown = (r: VerificationResult) =>
  r.environment === null
    ? 'Not established: the verifier stopped before it checked the issuer signature.'
    : ENVIRONMENT[r.environment];

/** A suggested endpoint by its host; any other only as UNNAMED_ENDPOINT (endpoints.ts). */
const endpointShown = (url: string): Child[] => {
  const host = suggestedHost(url);
  return host === null ? [UNNAMED_ENDPOINT] : [code(host)];
};

const code = (s: string) => h('code', {}, s);
const bad = (s: string) => h('strong', { class: 'bad' }, s);
const row = (label: string, ...value: Child[]) =>
  h('div', { class: 'row' }, h('dt', {}, label), h('dd', {}, ...value));
const facts = (...rows: Child[]) => h('dl', {}, ...rows);
const step = (title: string, plain: string, ...body: Child[]) =>
  h(
    'section',
    { class: 'step' },
    h('h3', {}, h('span', { class: 'ok' }, '✓'), title),
    h('p', {}, plain),
    ...body,
  );

const CUSTODY = {
  'vendor-managed':
    'Witnium attests that it holds the registry’s owner key on the organization’s behalf (vendor-managed).',
  'customer-declared':
    'Witnium attests that the organization declared it holds the registry’s owner key itself.',
} as const;

function banner(o: Outcome): VNode {
  // A sandbox pack verifies only under a sandbox trust file; its result is never production evidence.
  const sandbox = o.verdict === 'verified' && o.chain.environment === 'sandbox';
  const title =
    o.verdict === 'verified'
      ? sandbox
        ? 'Verified: SANDBOX test evidence'
        : 'Verified'
      : o.verdict === 'invalid'
        ? 'Not verified'
        : 'Could not finish';
  const text =
    o.verdict === 'verified'
      ? sandbox
        ? `${SANDBOX_LABEL} Every check passed under a Witnium sandbox trust file: the witness, the sandbox chain block that records it and the Ethereum anchor agree, and the witness is on the registry below. It proves nothing as evidence.`
        : 'Every check passed. The witness, the Witnium Chain block that records it and the Ethereum anchor agree, and the witness is on the registry below.'
      : o.verdict === 'invalid'
        ? 'A check failed: the pack does not prove what it claims, or not for the registry entered.'
        : 'The verifier could not read what it needs from Ethereum: the endpoint refused or failed, the anchor is not final yet, or it needs an endpoint for another chain (see the reason). This is not a failure of the evidence: try again, or try another endpoint.';
  return h(
    'div',
    { class: `banner ${o.verdict}${sandbox ? ' sandbox' : ''}` },
    h('h2', {}, title),
    h('p', {}, text),
    o.reason ? h('p', { class: 'reason' }, 'Reason: ', code(o.reason)) : null,
  );
}

/** Every signer the verifier checked, each with how it became a signing key. */
function signerRows(w: Witness): VNode[] {
  if (w.signers.length === 0)
    return [
      row('Signed by', 'No signer is reconstructed for this registry version.'),
    ];
  return w.signers.map((s, i) =>
    row(
      w.signers.length === 1
        ? 'Signing key'
        : `Signing key ${i + 1} of ${w.signers.length}`,
      code(hex0x(s.pubKey)),
      s.authorization === 'constructor'
        ? ' (authorized when the registry was created)'
        : ` (added by an owner-signed operation in Witnium Chain block ${s.addedAt.block.toLocaleString('en')})`,
    ),
  );
}

function identityRows(r: VerificationResult): VNode[] {
  if (!r.identity || !r.identity.included)
    return [row('Who the keys were issued to', 'Not included in this pack.')];
  return r.identity.signers.map((id) =>
    row(
      `Key ${hex0x(id.pubKey).slice(0, 10)}…`,
      id.attestation === 'none'
        ? 'No identity attestation for this key.'
        : id.purpose === 'witnium-vault'
          ? `Witnium attests that Witnium Vault signed with this key on behalf of user ${id.userId} of organization ${id.orgId}. This names the person Witnium Vault acted for; it is not that person’s own signature.`
          : `Witnium attests that this key was issued to user ${id.userId} of organization ${id.orgId} (key purpose: ${id.purpose}).`,
    ),
  );
}

function witnessStep(r: VerificationResult, w: Witness): VNode {
  return step(
    'The witness on Witnium Chain',
    w.capability === 'full'
      ? 'Witnium Chain recorded this witness in a block. The verifier checked the block header, the validators’ seals on it and the transaction itself, rebuilt the witness from it and checked each signer’s signature and authorization on the registry. The proof shows which keys signed, not who held them or who wrote what was signed.'
      : 'Witnium Chain recorded this witness in a block, and the verifier checked the block header, the validators’ seals on it and the transaction. The registry is version 2: its witness id cannot be recomputed from chain data, so this proves the witness’s existence and anchoring only, not who signed it.',
    facts(
      row('Witness', code(hex0x(w.witnessId))),
      row('Fingerprint witnessed', code(hex0x(w.dataId))),
      row(
        'Registry',
        code(w.contractAddress),
        ` (version ${w.registryVersion}, ${w.registry.contractId})`,
      ),
      row(
        'Witnium Chain block',
        `${w.besuBlockNumber.toLocaleString('en')}, at ${utc(w.besuBlockTime)}`,
      ),
      row(
        'Seals',
        'Committed seals from a quorum of the block’s validator set, each checked.',
      ),
      row('Transaction', code(w.transactionHash)),
      ...signerRows(w),
      ...identityRows(r),
      row(
        'Owner key',
        r.ownerCustody?.attestation === 'valid'
          ? CUSTODY[r.ownerCustody.custody]
          : 'Not attested in this pack.',
      ),
      w.unsignedFields.length
        ? row('Not covered by the signatures', w.unsignedFields.join(', '))
        : null,
    ),
    h(
      'p',
      { class: 'note' },
      'The block time above is asserted by Witnium Chain’s validators. Ethereum corroborates it (below); the proven “no later than” time is the Ethereum one.',
    ),
  );
}

const ETHERSCAN = 'https://etherscan.io/address/';

function anchorStep(i: InclusionFinding, n: number, of: number): VNode {
  return step(
    of === 1 ? 'The Ethereum anchor' : `Ethereum anchor ${n} of ${of}`,
    'Witnium Chain regularly writes a single fingerprint of its recent witnesses (a Merkle root) to a contract on Ethereum. The verifier read it through your Ethereum endpoint, at finalized state, and checked that this witness is inside it.',
    facts(
      row('Anchor', describeRef(i.anchor)),
      row(
        'Contract',
        i.ethereumChainId === 1 && /^0x[0-9a-fA-F]{40}$/.test(i.anchorContract)
          ? h(
              'a',
              {
                href: ETHERSCAN + i.anchorContract,
                target: '_blank',
                rel: 'noopener noreferrer',
              },
              i.anchorContract,
            )
          : code(i.anchorContract),
        ` on ${i.network ?? `Ethereum chain ${i.ethereumChainId}`}`,
      ),
      row(
        'Recorded on Ethereum',
        utc(i.ethereumTime),
        i.lateAnchor ? bad(' (late anchor)') : '',
      ),
      row(
        'Corroboration',
        `Ethereum confirms the Witnium Chain block time to within ${duration(i.corroborationWindowSeconds)}.`,
      ),
      row(
        'Validator set',
        i.validatorSet.status === 'authenticated'
          ? `Authenticated through Ethereum as of ${utc(i.validatorSet.asOfEthereumTime)}. ${i.validatorSet.detail}`
          : bad(`Not authenticated: ${i.validatorSet.reason}`),
      ),
      i.supplementRefKind
        ? row(
            'Supplement',
            `A ${i.supplementRefKind} supplement is self-dated: it proves nothing earlier than its own Ethereum time.`,
          )
        : null,
      ...i.notes.map((note) => row('Note', note)),
    ),
  );
}

function chainSteps(r: VerificationResult, w: Witness): VNode[] {
  return [
    witnessStep(r, w),
    ...r.inclusions.map((i, n) => anchorStep(i, n + 1, r.inclusions.length)),
  ];
}

/** The verifier's residual trust, verbatim: shown wherever checks are presented as passed. */
function rests(c: VerificationResult): VNode {
  return h(
    'section',
    { class: 'rests' },
    h('h3', {}, 'What this result rests on'),
    h(
      'p',
      {},
      'No proof is free of assumptions. The verifier lists exactly what this one still relies on:',
    ),
    h('ul', {}, ...c.residualTrust.map((t) => h('li', {}, t))),
  );
}

export function report(o: Outcome, ctx: Context): VNode {
  const { run, build } = ctx;
  // Endpoint failures reach the result only as check()'s fixed text: a suggested endpoint's host
  // and an HTTP status, never the URL nor any other endpoint's host.
  const out = h('article', { class: 'report' }, banner(o));
  const c = o.chain;
  const w = c.witness;
  const bound = c.provenUpperBound;
  if (o.verdict === 'verified' && w && bound) {
    out.children.push(
      h(
        'p',
        { class: 'headline' },
        'This witness existed no later than ',
        h('strong', {}, utc(bound.ethereumTime)),
        '.',
      ),
      h(
        'p',
        { class: 'sub' },
        `That time comes from Ethereum, not from Witnium: it is the time of the Ethereum block that recorded ${'anchor' in bound ? describeRef(bound.anchor) : `anchor ${bound.anchorId}`}, which contains this witness.`,
      ),
      ...chainSteps(c, w),
      step(
        'Bound to your registry',
        run.registry.fromPack
          ? 'The registry was taken from the pack itself (marked below). The pack is consistent with it, but that alone does not show it is the right one: compare it with your own records.'
          : 'You entered the registry yourself, so the result is tied to it: the witness is on this registry.',
        facts(
          row(
            'Registry',
            code(run.registry.address),
            run.registry.fromPack
              ? bad(' (taken from the pack)')
              : ' (entered by you)',
          ),
        ),
      ),
      rests(c),
    );
  }
  if (o.verdict !== 'verified' && c.verdict === 'verified' && w) {
    out.children.push(
      h(
        'section',
        { class: 'step checked' },
        h('h3', {}, 'What was checked'),
        h(
          'p',
          {},
          'The verifier checked the witness on Witnium Chain and its Ethereum anchor, below, and those checks passed. The check that failed is the registry: the witness is not on the one entered, so this result shows nothing about that registry. What the checks below rest on is listed after them.',
        ),
        facts(
          row('Registry of the witness', code(w.contractAddress)),
          row(
            'Registry entered',
            code(run.registry.address),
            run.registry.fromPack
              ? bad(' (taken from the pack)')
              : ' (entered by you)',
          ),
        ),
      ),
      ...chainSteps(c, w),
      rests(c),
    );
  }
  out.children.push(
    h(
      'section',
      { class: 'how' },
      h('h3', {}, 'How this was checked'),
      facts(
        row('Verification pack', run.packName),
        row('Environment', environmentShown(c)),
        row(
          'Registry',
          code(run.registry.address),
          run.registry.fromPack
            ? ' (taken from the pack)'
            : ' (entered by you)',
        ),
        row(
          'Ethereum endpoint',
          ...(run.endpoints.size === 0
            ? ['None']
            : [...run.endpoints].flatMap(([id, url]) => [
                ...endpointShown(url),
                ` (${chainName(id)}) `,
              ])),
        ),
        row('Verifier', `${build.name} ${build.version}, run in this browser`),
        row('Trust file SHA-256', code(build.trustSha256)),
        row('Page source', code(build.commit)),
        row('Checked', ctx.checkedAt.toISOString()),
      ),
      h(
        'p',
        { class: 'note' },
        'The same check runs on the command line: npx @witnium/chain-verify --pack … --trust node_modules/@witnium/chain-verify/trust/witnium-trust.json --ethereum-rpc 1=… (see its README). There the registry is yours to compare with the result.',
      ),
      h(
        'details',
        {},
        h('summary', {}, 'Full verifier result (JSON)'),
        h('pre', {}, JSON.stringify(c, null, 2)),
      ),
    ),
  );
  return out;
}
