/**
 * What the page does with a pack, without the page: read what it names (for
 * the reader to compare with their records), then verify it with
 * @witnium/chain-verify and bind the result to the registry the reader entered.
 * main.ts drives it from the inputs; the tests drive it directly.
 */
import {
  EthereumRpcError,
  verifyPack,
  type EthereumClient,
  type TrustConfig,
  type VerificationResult,
  type Verdict,
} from '@witnium/chain-verify';
import { endpointLabel } from './endpoints.js';

export const ADDRESS = /^0x[0-9a-fA-F]{40}$/;

export class PackError extends Error {}

/** What a pack names, read without trusting it: shown so the reader can compare it with their records. */
export type Named = {
  packVersion: string;
  witnessId: string;
  registry: string;
  /** Trusted Ethereum chains the pack's inclusions are on: an endpoint is required for each. */
  requiredChains: number[];
  /** The other chains the trust file pins anchors on: a ChainAnchorV3 supplement may refer to one. */
  optionalChains: number[];
};

/** The registry the result is bound to, and whether the reader took it from the pack. */
export type RegistryPin = { address: string; fromPack: boolean };

/** Everything one verification run reports on, fixed when the run starts. */
export type Run = {
  packText: string;
  packName: string;
  registry: RegistryPin;
  /** Ethereum chain id to RPC URL. */
  endpoints: ReadonlyMap<number, string>;
};

export type Outcome = {
  verdict: Verdict;
  reason: string | null;
  /** @witnium/chain-verify's own result for the pack. */
  chain: VerificationResult;
  /** Null when the verifier stopped before it established the witness's registry. */
  onPinnedRegistry: boolean | null;
};

/** Every Ethereum chain the trust file pins anchor contracts on. */
export function trustedChains(trust: TrustConfig): number[] {
  return [...new Set(trust.anchors.map((a) => a.chainId))];
}

const isObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v);

export function inspect(packText: string, trust: TrustConfig): Named {
  let pack: unknown;
  try {
    pack = JSON.parse(packText);
  } catch (e) {
    throw new PackError(`not JSON: ${(e as Error).message}`);
  }
  if (!isObject(pack)) throw new PackError('not a JSON object');
  const { packVersion, witness, inclusions } = pack;
  if (typeof packVersion !== 'string') throw new PackError('no packVersion');
  if (!isObject(witness)) throw new PackError('no witness');
  const { contractAddress, witnessId } = witness;
  if (typeof contractAddress !== 'string' || !ADDRESS.test(contractAddress))
    throw new PackError('the pack names no registry address');
  if (typeof witnessId !== 'string')
    throw new PackError('the pack names no witness id');
  if (!Array.isArray(inclusions)) throw new PackError('no inclusions');
  // Endpoints are asked for only on chains the trust file pins: an anchor on any other chain is
  // the verifier's to refuse, and it needs no endpoint to do so.
  const named = new Set(
    inclusions.map((i) => (isObject(i) ? i.ethereumChainId : undefined)),
  );
  const trusted = trustedChains(trust);
  return {
    packVersion,
    witnessId,
    registry: contractAddress,
    requiredChains: trusted.filter((c) => named.has(c)),
    optionalChains: trusted.filter((c) => !named.has(c)),
  };
}

/**
 * What the report may say about an endpoint's failure: its chain, the method,
 * the endpoint as endpointLabel() names it, and at most an HTTP status. The
 * verifier prefixes "Ethereum RPC: " to it in its reason. The Witnium Vault
 * page words it the same way.
 */
function endpointFailure(
  chainId: number,
  method: string,
  label: string,
  e: unknown,
): EthereumRpcError {
  const status =
    e instanceof EthereumRpcError ? /: HTTP (\d{3})$/.exec(e.message) : null;
  return new EthereumRpcError(
    `chain ${chainId}, ${method}: ${label} ${status ? `answered HTTP ${status[1]}` : 'failed, or gave an answer the verifier cannot use'}`,
  );
}

/**
 * leafFormat() is the one answer an endpoint gives as free text (every other
 * is a number, or hex the client has checked), and the verifier (since 1.4.2)
 * quotes a value it refuses in its reason: `leafFormat() is "<value>"`. It
 * accepts only "witnium-anchor-v2"; any other value is passed on as this fixed
 * one, which it refuses the same way, so the verdict is unchanged and the
 * reason cannot carry what the endpoint wrote (its own URL or key, say).
 */
const ACCEPTED_LEAF_FORMATS: ReadonlySet<unknown> = new Set([
  'witnium-anchor-v2',
]);
export const UNRECOGNIZED_LEAF_FORMAT = 'unrecognized-by-page';
const leafFormatShown = (format: unknown) =>
  ACCEPTED_LEAF_FORMATS.has(format) ? format : UNRECOGNIZED_LEAF_FORMAT;

/**
 * The client the verifier gets for an endpoint. Anything it throws, the
 * client's own errors and any other (a fetch failure can name the URL), is
 * replaced at this boundary by fixed text naming the chain, the method, the
 * endpoint as endpointLabel() names it (a suggested endpoint's host, no
 * other) and at most an HTTP status: a provider's error message can echo the
 * URL, whose host, path or query may hold an API key, and the report gets
 * printed. Its leafFormat() answers are limited as above. The verifier's
 * result itself is never edited.
 */
function guarded(
  connect: (url: string) => EthereumClient,
  chainId: number,
  url: string,
): EthereumClient {
  const label = endpointLabel(url);
  let client: EthereumClient;
  try {
    client = connect(url);
  } catch (e) {
    throw endpointFailure(chainId, 'connect', label, e);
  }
  return new Proxy(client, {
    get(target, prop, receiver) {
      const value: unknown = Reflect.get(target, prop, receiver);
      if (typeof value !== 'function') return value;
      return async (...args: unknown[]) => {
        let result: unknown;
        try {
          result = await (value as (...a: unknown[]) => Promise<unknown>).apply(
            target,
            args,
          );
        } catch (e) {
          throw endpointFailure(chainId, String(prop), label, e);
        }
        return prop === 'leafFormat' ? leafFormatShown(result) : result;
      };
    },
  });
}

export async function check(
  run: Run,
  deps: { trust: TrustConfig; connect: (url: string) => EthereumClient },
): Promise<Outcome> {
  const ethereum = new Map(
    [...run.endpoints].map(
      ([id, url]) => [id, guarded(deps.connect, id, url)] as const,
    ),
  );
  // The verifier's own result, unedited: the page decides on it and shows it as it is.
  const chain = await verifyPack(JSON.parse(run.packText), {
    trust: deps.trust,
    ethereum,
  });
  const registry = chain.witness?.contractAddress;
  const onPinnedRegistry =
    registry === undefined
      ? null
      : registry.toLowerCase() === run.registry.address.toLowerCase();
  if (chain.verdict === 'verified' && !onPinnedRegistry) {
    return {
      verdict: 'invalid',
      reason: `the witness is on registry ${registry}, not on the registry entered (${run.registry.address})`,
      chain,
      onPinnedRegistry: false,
    };
  }
  return {
    verdict: chain.verdict,
    reason: chain.reason,
    chain,
    onPinnedRegistry,
  };
}
