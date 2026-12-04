/**
 * What the tests run of the page, bundled by test/page-bundle.ts as the page
 * is: @witnium/chain-verify (plain JavaScript, no shims), the bundled trust
 * file, and the page's check and report.
 */
export {
  JsonRpcEthereumClient,
  parseTrustConfig,
  describeRef,
  verifyPack,
} from '@witnium/chain-verify';
export { default as bundledTrust } from '@witnium/chain-verify/trust/witnium-trust.json' with { type: 'json' };
export { check, inspect, PackError } from '../src/check.js';
export { report, utc } from '../src/report.js';
export { toText } from '../src/tree.js';
