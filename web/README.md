# Chain pack verifier page

One self-contained HTML file, `dist/witnium-chain-verify.html`, that verifies a Witnium Chain verification pack (2.0, 2.2 or 2.3) in the browser with `@witnium/chain-verify`. Open it, drop in the pack, enter the registry address from your own records and an Ethereum endpoint, and it runs the same checks as `npx @witnium/chain-verify` with Witnium's published trust file. The result is explained in plain language and can be printed or saved as PDF.

## Use it

Open https://witnium.github.io/chain-verify/, or download `witnium-chain-verify.html` from a [release](https://github.com/witnium/chain-verify/releases) and check its SHA-256 against that release's `SHA256SUMS` (`shasum -a 256 -c SHA256SUMS`). The Pages copy and the release asset are the same file. The downloaded copy works offline from disk. The page's footer names its package version and source commit, and links its release and `SHA256SUMS`; it never shows a hash of itself, since a page cannot vouch for its own bytes.

- **Nothing leaves the browser.** The page's Content-Security-Policy allows no network access but HTTPS requests, which go only to the Ethereum endpoint you enter, and runs only the page's own script (pinned by its SHA-256).
- **Works offline from disk.** Script, styles and the `@witnium/chain-verify` trust file are all inline; save the file and open it.
- **The registry comes from your records.** The page shows the registry the pack names, but the result is tied to it only when you enter it yourself; if you take it from the pack, the result says so. A pack whose witness is on another registry fails, and the page shows what did check out.
- **Ethereum endpoint.** Required for each trusted chain the pack's anchors are on, optional for the other chains in the trust file (a ChainAnchorV3 `LEGACY_ANCHOR` supplement can refer to one). It must answer `eth_getLogs` over 10,000-block ranges (pack 2.3). The page suggests public endpoints that do, but uses none unless you choose it. The report names a suggested endpoint by its host and any other only as "the endpoint you entered (address not shown)": a provider URL can hold an API key, and with some providers the host alone carries an account id.

## Build

The page is built from this repository's own package (`"@witnium/chain-verify": "file:.."`), so the page and the npm package of a release come from the same commit. Build the package first:

```sh
npm ci && npm run build    # at the repository root
cd web
npm ci
npm test                   # shims, the page's checks end to end, the built file
npm run build              # prints the file's path, size and SHA-256
```

The build prints the file's SHA-256; a release publishes it in `SHA256SUMS` beside the file, so anyone can check that their copy is the published one.

`@witnium/chain-verify` is written for Node. Two of its Node dependencies are replaced in this build only (`shims-plugin.mjs`): `crypto.createHash('sha256')` by `@noble/hashes`, and its Ed25519 check (`dist/ed25519.js`) by `@noble/curves` with RFC 8032 decoding, small-order keys and R refused, and the exact cofactorless equation, as OpenSSL and the package do. The plugin matches importers in the root's `dist/` by real path, and fails the build if the shims would not apply. `test/shims.test.ts` checks that both answer as the root's `dist/ed25519.js` does on the same vectors, and `test/page.test.ts` runs the page's checks and report through the same plugin. Any other Node module fails the build.

The shims are the same as those of Witnium Vault's verification page; keep them identical.
