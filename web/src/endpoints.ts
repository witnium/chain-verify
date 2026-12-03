/**
 * The public Ethereum endpoints the page suggests, and how the page names an
 * endpoint. A URL's path or query can hold an API key, and so can its host
 * alone (QuickNode's <name>.quiknode.pro, Chainstack's nd-….p2pify.com), and
 * the report gets printed and shared. So an endpoint is named by its host only
 * when its origin is exactly one of the suggestions below (https, default
 * port); any other is "the endpoint you entered (address not shown)".
 */

/**
 * Public endpoints that answered eth_getLogs over 10,000-block ranges on 2026-12-02 (publicnode
 * refuses such ranges on mainnet, so it is not offered there). Offered, never used unasked.
 */
export const SUGGESTED_RPCS: Readonly<Record<number, readonly string[]>> = {
  1: ['https://mainnet.gateway.tenderly.co', 'https://rpc.mevblocker.io'],
  11155111: ['https://ethereum-sepolia-rpc.publicnode.com'],
};

const SUGGESTED_ORIGINS: ReadonlySet<string> = new Set(
  Object.values(SUGGESTED_RPCS)
    .flat()
    .map((url) => new URL(url).origin),
);

export const UNNAMED_ENDPOINT = 'the endpoint you entered (address not shown)';

/** The host of a suggested endpoint, or null for any other (or an unparsable URL). */
export function suggestedHost(url: string): string | null {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return null;
  }
  return u.protocol === 'https:' && SUGGESTED_ORIGINS.has(u.origin)
    ? u.host
    : null;
}

/** How the page names an endpoint: a suggested endpoint's host, otherwise UNNAMED_ENDPOINT. */
export function endpointLabel(url: string): string {
  return suggestedHost(url) ?? UNNAMED_ENDPOINT;
}
