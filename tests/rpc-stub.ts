/**
 * A local Ethereum JSON-RPC stub serving the chain-API fixture's anchors
 * (tests/fixtures/ethereum.json): eth_chainId and eth_call(getAnchor,
 * leafFormat).
 */
import { createServer, Server } from 'http';
import { AddressInfo } from 'net';
import { readFileSync } from 'fs';
import { join } from 'path';
import { encodeBytes32String, Interface } from 'ethers';
import { anchorInterface, encodeGetAnchorResult, OnChainAnchor } from '../src/anchors';

const anchors = JSON.parse(readFileSync(join(__dirname, 'fixtures', 'ethereum.json'), 'utf8')) as Array<{
  chainId: number;
  contract: string;
  id: number;
  onChain: OnChainAnchor;
  finalized: boolean;
}>;

export function rpcServer(chainId: number): Promise<{ url: string; server: Server; calls: string[] }> {
  const calls: string[] = [];
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      const msg = JSON.parse(body) as { id: number; method: string; params: any[] };
      calls.push(msg.method);
      let result: unknown;
      if (msg.method === 'eth_chainId') result = '0x' + chainId.toString(16);
      else if (msg.method === 'eth_call') {
        const [{ to, data }, tag] = msg.params;
        const fn = anchorInterface.parseTransaction({ data });
        if (fn!.name === 'leafFormat') {
          result = new Interface(['function leafFormat() view returns (bytes32)']).encodeFunctionResult('leafFormat', [
            encodeBytes32String('witnium-anchor-v2'),
          ]);
        } else {
          const id = Number(fn!.args[0]);
          const a = anchors.find((x) => x.chainId === chainId && x.contract === to && x.id === id && (tag !== 'finalized' || x.finalized));
          result = encodeGetAnchorResult(a ? a.onChain : null);
        }
      }
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result }));
    });
  });
  return new Promise((resolve) =>
    server.listen(0, '127.0.0.1', () =>
      resolve({ url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, server, calls }),
    ),
  );
}
