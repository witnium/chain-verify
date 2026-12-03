/**
 * The verification page: the pack is read in the browser, verified with
 * @witnium/chain-verify exactly as the command line does, and explained in plain
 * language. The only network access is the Ethereum RPC endpoint the reader
 * enters.
 */
import { JsonRpcEthereumClient, parseTrustConfig } from '@witnium/chain-verify';
import trustJson from '@witnium/chain-verify/trust/witnium-trust.json' with { type: 'json' };
import {
  ADDRESS,
  check,
  inspect,
  type Named,
  type RegistryPin,
} from './check.js';
import { chainName, report, type Build } from './report.js';
import { el, toDom } from './dom.js';
import { SUGGESTED_RPCS } from './endpoints.js';

declare const BUILD: Build;

const trust = parseTrustConfig(trustJson);


const state: {
  packText: string | null;
  packName: string | null;
  named: Named | null;
  /** The registry was copied from the pack with "Use this" and not edited since. */
  registryFromPack: boolean;
  /** Each change of input starts a new run; a result from an older run is dropped. */
  run: number;
  /** Each pack selection; a read that finishes after a later selection is dropped. */
  packRead: number;
} = {
  packText: null,
  packName: null,
  named: null,
  registryFromPack: false,
  run: 0,
  packRead: 0,
};

const $ = <T extends HTMLElement>(id: string) => {
  const e = document.getElementById(id);
  if (!e) throw new Error(`the page has no #${id}`);
  return e as T;
};

/** The pack's text, refusing bytes that are not UTF-8, as the command line does. */
async function utf8(file: File): Promise<string> {
  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(
    await file.arrayBuffer(),
  );
}

const chains = (n: Named) => [...n.requiredChains, ...n.optionalChains];

/**
 * An endpoint for each trusted chain the pack's inclusions are on (required), and for the
 * other trusted chains (optional: a ChainAnchorV3 LEGACY_ANCHOR supplement can refer to an
 * earlier anchor there, and the verifier then needs that chain too). Untrusted chains get none.
 */
function showRpcFields(n: Named) {
  const box = $('rpcs');
  box.replaceChildren();
  for (const id of chains(n)) {
    const optional = n.optionalChains.includes(id);
    const input = el('input', {
      type: 'url',
      id: `rpc-${id}`,
      placeholder: 'https://…',
      autocomplete: 'off',
      spellcheck: 'false',
    });
    input.addEventListener('input', changed);
    const suggestions = (SUGGESTED_RPCS[id] ?? []).map((url) => {
      const b = el(
        'button',
        { type: 'button', class: 'chip' },
        url.replace(/^https:\/\//, ''),
      );
      b.addEventListener('click', () => {
        input.value = url;
        changed();
      });
      return b;
    });
    box.append(
      el(
        'label',
        { for: `rpc-${id}` },
        `${chainName(id)} RPC endpoint`,
        optional
          ? el(
              'span',
              { class: 'hint' },
              ' (optional: only if the result asks for it)',
            )
          : '',
      ),
      input,
      suggestions.length
        ? el(
            'div',
            { class: 'chips' },
            el('span', { class: 'hint' }, 'Public endpoints that work:'),
            ...suggestions,
          )
        : '',
    );
  }
}

/** The endpoints entered, or null while one is missing or not a plain https URL. */
function endpoints(): Map<number, string> | null {
  if (!state.named) return null;
  const out = new Map<number, string>();
  for (const id of chains(state.named)) {
    const v = $<HTMLInputElement>(`rpc-${id}`).value.trim();
    if (v === '' && state.named.optionalChains.includes(id)) continue;
    try {
      const u = new URL(v);
      if (u.protocol !== 'https:' || u.username || u.password) return null;
      out.set(id, u.href);
    } catch {
      return null;
    }
  }
  return out;
}

function registry(): RegistryPin | null {
  const address = $<HTMLInputElement>('registry').value.trim();
  return ADDRESS.test(address)
    ? { address, fromPack: state.registryFromPack }
    : null;
}

/** Any change of input: a shown or pending result no longer describes what is on the page. */
function changed() {
  state.run++;
  $('result').replaceChildren();
  $('actions').hidden = true;
  $('verify').textContent = 'Verify';
  refresh();
}

function refresh() {
  $<HTMLButtonElement>('verify').disabled = !(
    state.packText &&
    registry() &&
    endpoints()
  );
}

async function takePack(f: File) {
  const status = $('pack-status');
  const read = ++state.packRead;
  state.packText = state.packName = state.named = null;
  // A registry copied from the previous pack is that pack's, not this one's: clear it. One the
  // reader typed came from their own records and stays, still marked as entered by them.
  if (state.registryFromPack) {
    $<HTMLInputElement>('registry').value = '';
    state.registryFromPack = false;
  }
  $('pins').hidden = true;
  changed();
  status.textContent = `Reading ${f.name}…`;
  try {
    const text = await utf8(f);
    if (read !== state.packRead) return;
    state.named = inspect(text, trust);
    state.packText = text;
    state.packName = f.name;
    status.replaceChildren(
      el('strong', {}, f.name),
      ` · ${f.size.toLocaleString('en')} bytes · pack ${state.named.packVersion}`,
    );
    $('named-witness').textContent = state.named.witnessId;
    $('named-registry').textContent = state.named.registry;
    $('pins').hidden = false;
    showRpcFields(state.named);
  } catch (e) {
    if (read !== state.packRead) return;
    status.replaceChildren(
      el(
        'span',
        { class: 'bad' },
        `${f.name}: not a readable verification pack (${(e as Error).message})`,
      ),
    );
  }
  changed();
}

function dropZone(zoneId: string, inputId: string, take: (f: File) => void) {
  const zone = $(zoneId);
  const input = $<HTMLInputElement>(inputId);
  zone.addEventListener('click', () => input.click());
  zone.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') input.click();
  });
  input.addEventListener(
    'change',
    () => input.files?.[0] && take(input.files[0]),
  );
  zone.addEventListener('dragover', (e) => {
    e.preventDefault();
    zone.classList.add('over');
  });
  zone.addEventListener('dragleave', () => zone.classList.remove('over'));
  zone.addEventListener('drop', (e) => {
    e.preventDefault();
    zone.classList.remove('over');
    const f = e.dataTransfer?.files[0];
    if (f) take(f);
  });
}

async function verify() {
  // Everything this run reports on is fixed here; later changes start a new run.
  const pin = registry();
  const urls = endpoints();
  const { packText, packName } = state;
  if (!packText || !packName || !pin || !urls) return;
  const run = { packText, packName, registry: pin, endpoints: urls };
  const id = ++state.run;
  const button = $<HTMLButtonElement>('verify');
  button.disabled = true;
  button.textContent = 'Verifying…';
  const out = $('result');
  $('actions').hidden = true;
  out.replaceChildren(
    el(
      'p',
      { class: 'hint' },
      'Checking Witnium Chain’s blocks and the Ethereum anchor. This reads Ethereum through your endpoint and can take a minute.',
    ),
  );
  try {
    const outcome = await check(run, {
      trust,
      connect: (url) => new JsonRpcEthereumClient(url),
    });
    if (id !== state.run) return;
    out.replaceChildren(
      toDom(report(outcome, { run, build: BUILD, checkedAt: new Date() })),
    );
    $('actions').hidden = false;
  } catch (e) {
    if (id !== state.run) return;
    out.replaceChildren(
      el(
        'p',
        { class: 'bad' },
        `The verifier stopped: ${(e as Error).message}`,
      ),
    );
  }
  button.textContent = 'Verify';
  refresh();
  out.scrollIntoView({ behavior: 'smooth' });
}

dropZone('pack-zone', 'pack-input', (f) => void takePack(f));
$('registry').addEventListener('input', () => {
  state.registryFromPack = false;
  changed();
});
$('use-named').addEventListener('click', () => {
  if (!state.named) return;
  $<HTMLInputElement>('registry').value = state.named.registry;
  state.registryFromPack = true;
  changed();
});
$('verify').addEventListener('click', () => void verify());
$('print').addEventListener('click', () => window.print());
// The release this page belongs to, and the published SHA-256 a copy is checked
// against. The page never shows a hash of itself: a page cannot vouch for its own bytes.
$('build').replaceChildren(
  el('a', { href: BUILD.release, rel: 'noopener noreferrer' }, `${BUILD.name} ${BUILD.version}`),
  ` · trust file SHA-256 ${BUILD.trustSha256.slice(0, 16)}… · source ${BUILD.commit} · `,
  el('a', { href: BUILD.sha256sums, rel: 'noopener noreferrer' }, 'SHA256SUMS'),
);
