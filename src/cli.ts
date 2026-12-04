#!/usr/bin/env node
/**
 * witnium-chain-verify --pack <pack.json> --trust <trust.json>
 *                --ethereum-rpc <chainId>=<url> [--ethereum-rpc ...] [--json]
 *
 * Exit codes: 0 verified production (live) evidence, 4 verified Witnium
 * sandbox evidence (test evidence, no evidentiary value), 1 invalid,
 * 3 inconclusive, 2 usage or input error. A script that accepts only 0
 * never accepts sandbox evidence.
 */

import { readFileSync } from 'fs';
import { JsonRpcEthereumClient, EthereumClient } from './anchors';
import { parseTrustConfig } from './trust-config';
import { describeRef, ethereumNetwork, verifyPack } from './verify';
import type { VerificationResult } from './result-types';

const USAGE =
  'usage: witnium-chain-verify --pack <pack.json> --trust <trust.json> --ethereum-rpc <chainId>=<url> [--ethereum-rpc ...] [--json]';

export interface CliArgs {
  pack: string;
  trust: string;
  rpcs: Map<number, string>;
  json: boolean;
}

export function parseArgs(argv: string[]): CliArgs {
  let pack: string | null = null;
  let trust: string | null = null;
  let json = false;
  const rpcs = new Map<number, string>();
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const value = () => {
      const v = argv[++i];
      if (v === undefined) throw new Error(`${a} needs a value`);
      return v;
    };
    if (a === '--pack') pack = value();
    else if (a === '--trust') trust = value();
    else if (a === '--json') json = true;
    else if (a === '--ethereum-rpc') {
      const m = /^([1-9][0-9]*)=(https?:\/\/.+)$/.exec(value());
      if (!m) throw new Error('--ethereum-rpc must be <chainId>=<http(s) url>');
      const chainId = Number(m[1]);
      if (rpcs.has(chainId)) throw new Error(`--ethereum-rpc given twice for chain ${chainId}`);
      rpcs.set(chainId, m[2]);
    } else throw new Error(`unknown argument ${a}`);
  }
  if (!pack || !trust) throw new Error('--pack and --trust are required');
  if (rpcs.size === 0) throw new Error('at least one --ethereum-rpc is required');
  return { pack, trust, rpcs, json };
}

const hours = (seconds: number): string => `${(seconds / 3600).toFixed(1)} h`;

/** `Sepolia (chain 11155111)`; a chain id the table doesn't name as `Ethereum chain N`. */
const networkOf = (chainId: number): string => {
  const name = ethereumNetwork(chainId);
  return name === null ? `Ethereum chain ${chainId}` : `${name} (chain ${chainId})`;
};

/** 0 verified live, 4 verified sandbox, 1 invalid, 3 inconclusive. */
export function exitCode(r: VerificationResult): number {
  if (r.verdict === 'verified') return r.environment === 'live' ? 0 : 4;
  return r.verdict === 'invalid' ? 1 : 3;
}

export function render(r: VerificationResult): string {
  const lines: string[] = [];
  const sandbox = r.verdict === 'verified' && r.environment === 'sandbox';
  lines.push(
    `verdict: ${r.verdict.toUpperCase()}${sandbox ? ' (SANDBOX: test evidence, no evidentiary value)' : ''}${r.reason ? ` (${r.reason})` : ''}`,
  );
  const w = r.witness;
  if (w) {
    lines.push(
      `witness 0x${w.witnessId} on registry v${w.registryVersion} ${w.contractAddress}`,
      `  dataId 0x${w.dataId}`,
      `  Besu block ${w.besuBlockNumber} at ${new Date(w.besuBlockTime * 1000).toISOString()} (validator-asserted time)`,
      `  capability: ${w.capability === 'full' ? 'full (id, signed payload and signer authorization reconstructed)' : 'existence and anchor inclusion only (v2 registry)'}`,
    );
    for (const s of w.signers) {
      lines.push(`  signer 0x${s.pubKey}: ${s.authorization} at block ${s.addedAt.block}`);
    }
    if (w.unsignedFields.length > 0) lines.push(`  not covered by signer signatures: ${w.unsignedFields.join(', ')}`);
    if (w.recordedTimestamp !== null) lines.push(`  recorded timestamp (calldata, not block time): ${w.recordedTimestamp}`);
    const unsigned = w.ownerOperations.filter((o) => !o.ownerSigned);
    if (unsigned.length > 0) {
      lines.push(`  ${unsigned.length} owner operation(s) executed without a valid owner signature: nonces ${unsigned.map((o) => o.nonce).join(', ')}`);
    }
  }
  for (const i of r.inclusions) {
    lines.push(
      `${describeRef(i.anchor)} (${i.kind}) on ${networkOf(i.ethereumChainId)} ${i.anchorContract}`,
      `  Ethereum time ${new Date(i.ethereumTime * 1000).toISOString()}, ${hours(i.lagSeconds)} after its period ended${i.lateAnchor ? ' (LATE ANCHOR)' : ''}`,
      `  the Besu block time is corroborated by Ethereum only to within ${hours(i.corroborationWindowSeconds)}`,
      i.validatorSet.status === 'authenticated'
        ? `  validator set authenticated as of ${new Date(i.validatorSet.asOfEthereumTime * 1000).toISOString()}: ${i.validatorSet.detail}`
        : `  validator set NOT authenticated: ${i.validatorSet.reason}`,
      ...i.notes.map((n) => `  note: ${n}`),
    );
  }
  if (r.provenUpperBound) {
    lines.push(`proven to exist no later than ${new Date(r.provenUpperBound.ethereumTime * 1000).toISOString()} (${'anchor' in r.provenUpperBound ? describeRef(r.provenUpperBound.anchor) : `anchor ${r.provenUpperBound.anchorId}`})`);
  }
  if (r.earliestAuthenticated) {
    lines.push(`with an authenticated validator set: no later than ${new Date(r.earliestAuthenticated.ethereumTime * 1000).toISOString()} (${'anchor' in r.earliestAuthenticated ? describeRef(r.earliestAuthenticated.anchor) : `anchor ${r.earliestAuthenticated.anchorId}`})`);
  }
  if (r.ownerCustody?.attestation === 'valid') {
    lines.push(`owner custody: ${r.ownerCustody.custody} (attested by 0x${r.ownerCustody.attesterPublicKey.replace(/^0x/, '')})`);
  } else if (r.ownerCustody?.attestation === 'none') {
    lines.push('owner custody: not attested in this pack');
  }
  if (r.identity === null) {
    // Verification stopped before identity was checked.
  } else if (!r.identity.included) {
    lines.push('identity: not included in this pack');
  } else {
    for (const id of r.identity.signers) {
      lines.push(
        id.attestation === 'none'
          ? `identity 0x${id.pubKey}: no attestation`
          : id.purpose === 'witnium-vault'
            ? `identity 0x${id.pubKey}: witnessed by Witnium Vault on behalf of user ${id.userId}, org ${id.orgId} (authorization ${id.authorizationId})`
            : `identity 0x${id.pubKey}: user ${id.userId}, org ${id.orgId} (${id.purpose})`,
      );
    }
  }
  if (r.verdict === 'verified') {
    lines.push('this result rests on:', ...r.residualTrust.map((t) => `  - ${t}`));
  }
  return lines.join('\n');
}

export async function main(argv: string[]): Promise<number> {
  let args: CliArgs;
  let pack: unknown;
  let trust;
  try {
    args = parseArgs(argv);
    pack = JSON.parse(readFileSync(args.pack, 'utf8'));
    trust = parseTrustConfig(JSON.parse(readFileSync(args.trust, 'utf8')));
  } catch (e) {
    process.stderr.write(`${(e as Error).message}\n${USAGE}\n`);
    return 2;
  }
  const ethereum = new Map<number, EthereumClient>();
  for (const [chainId, url] of args.rpcs) ethereum.set(chainId, new JsonRpcEthereumClient(url));
  const result = await verifyPack(pack, { trust, ethereum });
  process.stdout.write((args.json ? JSON.stringify(result, null, 2) : render(result)) + '\n');
  return exitCode(result);
}

if (require.main === module) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (e) => {
      process.stderr.write(`${(e as Error).stack ?? String(e)}\n`);
      process.exit(2);
    },
  );
}
