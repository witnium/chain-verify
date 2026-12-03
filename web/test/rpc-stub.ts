/**
 * A local Ethereum JSON-RPC stub serving the package's fixture anchors
 * (tests/fixtures/ethereum.json at the repository root): eth_chainId and
 * eth_call(getAnchor, leafFormat). Adapted from the package's
 * tests/rpc-stub.ts with the ABI encoding written out, so this package needs
 * no ethers. The URL path is ignored: tests put a stand-in API key there.
 */
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { readFileSync } from 'node:fs';
import { keccak_256 } from '@noble/hashes/sha3';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils';

type OnChain = {
  merkleRoot: string;
  besuBlockHash: string;
  besuBlockNumber: number;
  periodStart: number;
  periodEnd: number;
  witnessCount: number;
  createdAt: number;
};
const anchors = JSON.parse(
  readFileSync(
    new URL('../../tests/fixtures/ethereum.json', import.meta.url),
    'utf8',
  ),
) as Array<{
  chainId: number;
  contract: string;
  id: number;
  onChain: OnChain;
  finalized: boolean;
}>;

const selector = (signature: string) =>
  bytesToHex(keccak_256(utf8ToBytes(signature)).subarray(0, 4));
const GET_ANCHOR = selector('getAnchor(uint256)');
const LEAF_FORMAT = selector('leafFormat()');
const word = (n: number | bigint) => BigInt(n).toString(16).padStart(64, '0');
const bytes32 = (hex: string) => hex.replace(/^0x/, '').padStart(64, '0');

function encodeGetAnchor(a: OnChain | null): string {
  if (!a) return '0x' + word(0).repeat(8);
  return (
    '0x' +
    bytes32(a.merkleRoot) +
    bytes32(a.besuBlockHash) +
    [
      a.besuBlockNumber,
      a.periodStart,
      a.periodEnd,
      a.witnessCount,
      a.createdAt,
      1,
    ]
      .map(word)
      .join('')
  );
}

/** `leafFormat`: what the anchor contract's leafFormat() answers (at most 32 bytes of text). */
export function rpcServer(
  chainId: number,
  { leafFormat }: { leafFormat: string },
): Promise<{ url: (path: string) => string; server: Server; calls: string[] }> {
  const calls: string[] = [];
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      const msg = JSON.parse(body) as {
        id: number;
        method: string;
        params: [{ to: string; data: string }, string];
      };
      calls.push(msg.method);
      let result: unknown;
      let error: { code: number; message: string } | undefined;
      if (msg.method === 'eth_chainId') result = '0x' + chainId.toString(16);
      else if (msg.method === 'eth_call') {
        const [{ to, data }, tag] = msg.params;
        const fn = data.slice(2, 10);
        if (fn === LEAF_FORMAT)
          result = '0x' + bytesToHex(utf8ToBytes(leafFormat)).padEnd(64, '0');
        else if (fn === GET_ANCHOR) {
          const id = Number(BigInt('0x' + data.slice(10, 74)));
          const a = anchors.find(
            (x) =>
              x.chainId === chainId &&
              x.contract === to &&
              x.id === id &&
              (tag !== 'finalized' || x.finalized),
          );
          result = encodeGetAnchor(a ? a.onChain : null);
        } else
          error = {
            code: -32601,
            message: `the stub does not know eth_call ${fn}`,
          };
      } else
        error = {
          code: -32601,
          message: `the stub does not know ${msg.method}`,
        };
      res.setHeader('content-type', 'application/json');
      res.end(
        JSON.stringify(
          error
            ? { jsonrpc: '2.0', id: msg.id, error }
            : { jsonrpc: '2.0', id: msg.id, result },
        ),
      );
    });
  });
  return new Promise((resolve) =>
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address() as AddressInfo;
      resolve({
        url: (path) => `http://127.0.0.1:${port}${path}`,
        server,
        calls,
      });
    }),
  );
}
