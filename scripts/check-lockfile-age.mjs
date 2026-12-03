#!/usr/bin/env node
/**
 * Supply-chain quarantine check: fails when any package version resolved in
 * a lockfile was published to the npm registry less than 14 days ago.
 *
 *   node scripts/check-lockfile-age.mjs <lockfile> [<lockfile> ...]
 *
 * Supports npm `package-lock.json` (lockfileVersion 2 and 3) and pnpm
 * `pnpm-lock.yaml` (lockfile 6.x and 9.x). Every resolved package is
 * checked: direct, transitive, dev and optional. A package that does not
 * resolve from registry.npmjs.org (git, tarball URL, another registry) has
 * no verifiable publish date and fails the check, as does a registry
 * lookup that fails. Local links and workspace packages are not
 * published, so they are skipped, and so are npm's bundled dependencies
 * (they ship inside their parent's tarball).
 *
 * Exempt from the age check, by exact name: the packages Witnium itself
 * publishes under @witnium (WITNIUM_PACKAGES).
 * They must still be the registry's own bytes. Add nothing else without the
 * owner's approval.
 *
 * Security fixes: a version younger than 14 days passes when `security-exceptions.json` in the working
 * directory names it (with the version it replaced) and the whole check of
 * `security-fix-check.mjs` (vendored next to this file) passes
 * again here: the entry's own claims are not trusted. An entry past its
 * `expires` date fails the check: remove it. GITHUB_TOKEN, when set,
 * authenticates the GitHub lookups.
 *
 * An entry's `from` must be proven: that name and version is in a lockfile
 * of the base commit LOCKFILE_BASE (the PR base, or the commit before a
 * push), or the base already has the identical entry (proven when it was
 * added). LOCKFILE_BASE is required whenever there are entries.
 *
 * Every registry package must also be the registry's own bytes: its lockfile
 * `integrity` (required) must equal the registry's for that name and
 * version, and a `resolved` URL must be the registry's tarball URL for it.
 *
 * The same file is vendored into Witnium's other repositories; keep the
 * copies' code identical.
 *
 * No dependencies: Node >= 20 (global fetch).
 */

import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { basename } from 'node:path';
import { pathToFileURL } from 'node:url';
import { checkSecurityFix } from './security-fix-check.mjs';

export const MIN_AGE_DAYS = 14;
export const EXCEPTIONS_FILE = 'security-exceptions.json';
const EXCEPTION_BASES = new Set(['provenance', 'tag-match', 'wait-72h']);
export const WITNIUM_PACKAGES = new Set([
  '@witnium/witniumchain',
  '@witnium/verify',
  '@witnium/chain-verify',
  '@witnium/vault-verify',
  '@witnium/cli',
]);
const REGISTRY = 'https://registry.npmjs.org';
const CONCURRENCY = 16;
const ATTEMPTS = 3;

/**
 * @typedef {{ name: string, version: string, source: 'registry', integrity?: string, resolved?: string }} RegistryPackage
 * @typedef {{ name: string, version: string, source: 'other', detail: string }} OtherPackage
 * @typedef {RegistryPackage | OtherPackage} LockedPackage
 */

/** `node_modules/a/node_modules/@s/b` -> `@s/b`. */
function nameFromLockPath(path) {
  const i = path.lastIndexOf('node_modules/');
  return path.slice(i + 'node_modules/'.length);
}

/**
 * Packages resolved in an npm package-lock.json (v2/v3 `packages` map).
 * @returns {LockedPackage[]}
 */
export function parseNpmLock(text) {
  const lock = JSON.parse(text);
  if (lock.lockfileVersion !== 2 && lock.lockfileVersion !== 3) {
    throw new Error(
      `unsupported package-lock lockfileVersion ${lock.lockfileVersion} (need 2 or 3)`,
    );
  }
  /** @type {LockedPackage[]} */
  const out = [];
  for (const [path, entry] of Object.entries(lock.packages ?? {})) {
    if (path === '' || !path.includes('node_modules/')) continue; // root, workspaces
    if (entry.link || entry.inBundle) continue;
    const name = entry.name ?? nameFromLockPath(path);
    const version = entry.version;
    if (typeof version !== 'string') {
      throw new Error(`${path}: no version in the lockfile`);
    }
    // npm leaves `resolved` out for packages from the default registry
    // when the lockfile was written with omit-lockfile-registry-resolved.
    const resolved = entry.resolved;
    const registryTarball =
      (resolved === undefined || resolved.startsWith(`${REGISTRY}/`)) &&
      /^\d+\.\d+\.\d+/.test(version);
    out.push(
      registryTarball
        ? {
            name,
            version,
            source: 'registry',
            ...(entry.integrity ? { integrity: entry.integrity } : {}),
            ...(resolved ? { resolved } : {}),
          }
        : {
            name,
            version,
            source: 'other',
            detail: `resolved ${resolved ?? '(missing)'}`,
          },
    );
  }
  return out;
}

/** Unquote a YAML mapping key. */
function yamlKey(raw) {
  const t = raw.trim();
  if (t.startsWith("'") && t.endsWith("'"))
    return t.slice(1, -1).replace(/''/g, "'");
  if (t.startsWith('"') && t.endsWith('"')) return JSON.parse(t);
  return t;
}

/**
 * Packages in a pnpm-lock.yaml `packages:` section. Keys are
 * `name@version` (9.x) or `/name@version` (6.x), optionally followed by a
 * peer suffix `(…)`. An entry whose resolution has no `integrity` (tarball,
 * git, directory) is not from the registry.
 * @returns {LockedPackage[]}
 */
export function parsePnpmLock(rawText) {
  // CRLF checkouts (core.autocrlf) must parse exactly like LF ones.
  const text = rawText.replace(/\r\n?/g, '\n');
  const versionLine = /^lockfileVersion:\s*'?([0-9.]+)'?\s*$/m.exec(text);
  const major = versionLine ? Number(versionLine[1].split('.')[0]) : NaN;
  if (major !== 6 && major !== 9) {
    throw new Error(
      `unsupported pnpm lockfileVersion ${versionLine?.[1] ?? '(missing)'} (need 6.x or 9.x)`,
    );
  }
  const lines = text.split('\n');
  const start = lines.findIndex((l) => l === 'packages:');
  if (start === -1) return [];
  /** @type {LockedPackage[]} */
  const out = [];
  /** @type {{ name: string, version: string, body: string[] } | undefined} */
  let current;
  const flush = () => {
    if (!current) return;
    const resolution =
      current.body.find((l) => /^\s{4}resolution:/.test(l)) ?? '';
    const fromRegistry =
      /integrity:/.test(resolution) && !/tarball:/.test(resolution);
    const integrity = /integrity:\s*([^,}\s]+)/.exec(resolution)?.[1];
    out.push(
      fromRegistry
        ? {
            name: current.name,
            version: current.version,
            source: 'registry',
            ...(integrity ? { integrity } : {}),
          }
        : {
            name: current.name,
            version: current.version,
            source: 'other',
            detail: resolution.trim() || 'no resolution',
          },
    );
    current = undefined;
  };
  for (const line of lines.slice(start + 1)) {
    if (line !== '' && !line.startsWith(' ')) break; // next top-level section
    const key = /^ {2}(\S.*):\s*$/.exec(line);
    if (key) {
      flush();
      let spec = yamlKey(key[1]);
      if (major === 6) spec = spec.replace(/^\//, '');
      spec = spec.replace(/\(.*$/, ''); // peer-dependency suffix
      const at = spec.lastIndexOf('@');
      if (at <= 0) throw new Error(`cannot parse pnpm package key '${key[1]}'`);
      current = {
        name: spec.slice(0, at),
        version: spec.slice(at + 1),
        body: [],
      };
    } else if (current) {
      current.body.push(line);
    }
  }
  flush();
  return out;
}

export function parseLockfile(path, text) {
  const file = basename(path);
  if (file === 'package-lock.json') return parseNpmLock(text);
  if (file === 'pnpm-lock.yaml') return parsePnpmLock(text);
  throw new Error(`${path}: not a package-lock.json or pnpm-lock.yaml`);
}

/**
 * @typedef {{ ecosystem: 'npm', package: string, from: string, version: string,
 *   advisory: string, basis: string, checkedAt: string, expires: string }} SecurityException
 */

/**
 * The entries of a security-exceptions.json, strictly: a JSON array of
 * objects with every field; anything else throws.
 * @returns {SecurityException[]}
 */
export function parseExceptions(text) {
  const list = JSON.parse(text);
  if (!Array.isArray(list))
    throw new Error(`${EXCEPTIONS_FILE}: not a JSON array`);
  return list.map((e, i) => {
    const at = `${EXCEPTIONS_FILE}[${i}]`;
    for (const k of [
      'ecosystem',
      'package',
      'from',
      'version',
      'advisory',
      'basis',
      'checkedAt',
      'expires',
    ]) {
      if (typeof e?.[k] !== 'string' || e[k] === '')
        throw new Error(`${at}: ${k} missing`);
    }
    if (e.ecosystem !== 'npm')
      throw new Error(`${at}: ecosystem ${e.ecosystem} is not npm`);
    if (!/^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$/.test(e.advisory)) {
      throw new Error(`${at}: advisory ${e.advisory} is not a GHSA id`);
    }
    if (!EXCEPTION_BASES.has(e.basis))
      throw new Error(
        `${at}: basis ${e.basis} is not one of ${[...EXCEPTION_BASES].join(', ')}`,
      );
    if (!/^\d{4}-\d{2}-\d{2}$/.test(e.expires))
      throw new Error(`${at}: expires ${e.expires} is not YYYY-MM-DD`);
    return e;
  });
}

/**
 * Re-run the whole security-fix check for an entry. Resolves to null when it
 * passes now for the advisory the entry names, otherwise to why not.
 * @param {SecurityException} e
 */
export async function verifyException(e, now) {
  const r = await checkSecurityFix({
    ecosystem: 'npm',
    pkg: e.package,
    from: e.from,
    to: e.version,
    now,
  });
  if (r.verdict === 'not-allowed') return r.reason;
  if (r.verdict === 'allowed-after') {
    return `not before ${r.allowedFrom} (no provenance or tag match)`;
  }
  if (r.verdict !== 'allowed-now') return `unexpected verdict ${r.verdict}`;
  if (r.advisory !== e.advisory) {
    return `the check passes on ${r.advisory}, not the entry's ${e.advisory}`;
  }
  return null;
}

/**
 * From the registry: every version's publish time, tarball URL and integrity.
 * @returns {Promise<{ time: Record<string, string>, dist: Record<string, { tarball?: string, integrity?: string }> }>}
 */
export async function fetchRegistry(name) {
  const url = `${REGISTRY}/${name.replace('/', '%2F')}`;
  let lastError;
  for (let attempt = 1; attempt <= ATTEMPTS; attempt++) {
    try {
      const res = await fetch(url, { headers: { accept: 'application/json' } });
      if (!res.ok) {
        const wait = Number(res.headers.get('retry-after'));
        if ((res.status === 429 || res.status === 503) && wait > 0) {
          await new Promise((r) => setTimeout(r, Math.min(wait, 60) * 1000));
        }
        throw new Error(`HTTP ${res.status}`);
      }
      const doc = await res.json();
      if (!doc.time || typeof doc.time !== 'object') {
        throw new Error('registry document has no time map');
      }
      const dist = {};
      for (const [v, m] of Object.entries(doc.versions ?? {})) {
        dist[v] = { tarball: m?.dist?.tarball, integrity: m?.dist?.integrity };
      }
      return { time: doc.time, dist };
    } catch (error) {
      lastError = error;
      await new Promise((r) => setTimeout(r, 500 * attempt));
    }
  }
  throw new Error(
    `${name}: registry lookup failed (${lastError?.message ?? lastError})`,
  );
}

/**
 * The violations among `packages`: too young, unknown publish date, not
 * from the registry, or lookup failed. `publishTimes(name)` resolves to the
 * registry's `time` map.
 * @param {LockedPackage[]} packages
 * @returns {Promise<string[]>}
 */
export async function findViolations(
  packages,
  registry,
  now,
  minAgeDays = MIN_AGE_DAYS,
  exceptions = [],
  verify = verifyException,
) {
  const cutoff = now.getTime() - minAgeDays * 24 * 60 * 60 * 1000;
  const problems = [];
  const today = now.toISOString().slice(0, 10);
  for (const e of exceptions) {
    if (e.expires < today) {
      problems.push(
        `${EXCEPTIONS_FILE}: the entry for ${e.package}@${e.version} expired on ${e.expires}; remove it`,
      );
    }
  }
  const exceptionFor = (name, version) =>
    exceptions.find(
      (e) => e.package === name && e.version === version && e.expires >= today,
    );
  const unique = new Map();
  for (const p of packages) {
    if (p.source === 'other') {
      problems.push(
        `${p.name}@${p.version}: not from ${REGISTRY}, age unverifiable (${p.detail})`,
      );
      continue;
    }
    if (p.integrity === undefined) {
      problems.push(
        `${p.name}@${p.version}: no integrity in the lockfile, so its bytes are unverified`,
      );
      continue;
    }
    // Two entries for one name and version may point at different bytes:
    // each distinct one is checked.
    unique.set(
      `${p.name}@${p.version} ${p.integrity ?? ''} ${p.resolved ?? ''}`,
      p,
    );
  }
  const byName = new Map();
  for (const p of unique.values()) {
    byName.set(p.name, [...(byName.get(p.name) ?? []), p]);
  }
  const names = [...byName.keys()].sort();
  let next = 0;
  const worker = async () => {
    while (next < names.length) {
      const name = names[next++];
      let reg;
      try {
        reg = await registry(name);
      } catch (error) {
        problems.push(error instanceof Error ? error.message : String(error));
        continue;
      }
      for (const p of byName.get(name)) {
        const version = p.version;
        const dist = reg.dist?.[version];
        if (p.integrity !== undefined && p.integrity !== dist?.integrity) {
          problems.push(
            `${name}@${version}: the lockfile integrity is not the registry's for this version`,
          );
          continue;
        }
        if (p.resolved !== undefined && p.resolved !== dist?.tarball) {
          problems.push(
            `${name}@${version}: the lockfile resolves ${p.resolved}, not the registry's tarball for this version`,
          );
          continue;
        }
        // Witnium's own packages: only the age is exempt.
        if (WITNIUM_PACKAGES.has(name)) continue;
        const published = reg.time[version];
        if (
          typeof published !== 'string' ||
          Number.isNaN(Date.parse(published))
        ) {
          problems.push(`${name}@${version}: the registry has no publish date`);
        } else if (Date.parse(published) > cutoff) {
          const e = exceptionFor(name, version);
          let why = null;
          if (e) {
            try {
              why = await verify(e, now);
            } catch (error) {
              why = error instanceof Error ? error.message : String(error);
            }
          }
          if (!e) {
            problems.push(
              `${name}@${version}: published ${published}, less than ${minAgeDays} days ago`,
            );
          } else if (why !== null) {
            problems.push(
              `${name}@${version}: published ${published}, less than ${minAgeDays} days ago; its security exception does not hold: ${why}`,
            );
          }
        }
      }
    }
  };
  await Promise.all(Array.from({ length: CONCURRENCY }, worker));
  return problems.sort();
}

/**
 * The entries whose `from` the base commit does not prove, as problems.
 * `baseLocks` are the base's lockfiles as [path, text]; `baseExceptionsText`
 * is its security-exceptions.json, or null.
 * @param {SecurityException[]} exceptions
 */
export function unprovenExceptions(exceptions, baseLocks, baseExceptionsText) {
  const locked = new Set();
  for (const [path, text] of baseLocks) {
    for (const p of parseLockfile(path, text))
      locked.add(`${p.name}@${p.version}`);
  }
  const before =
    baseExceptionsText === null ? [] : parseExceptions(baseExceptionsText);
  const same = (a, b) =>
    ['ecosystem', 'package', 'from', 'version', 'advisory'].every(
      (k) => a[k] === b[k],
    );
  return exceptions
    .filter(
      (e) =>
        !locked.has(`${e.package}@${e.from}`) &&
        !before.some((b) => same(b, e)),
    )
    .map(
      (e) =>
        `${EXCEPTIONS_FILE}: the entry for ${e.package}@${e.version} claims to replace ${e.package}@${e.from}, which no lockfile of the base commit has`,
    );
}

/** The base commit's tracked lockfiles and exceptions file, read with git. */
function readBase(base) {
  const git = (...args) =>
    execFileSync('git', args, {
      encoding: 'utf8',
      maxBuffer: 256 << 20,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  const files = git('ls-tree', '-r', '--name-only', base)
    .split('\n')
    .filter((f) => /(^|\/)(package-lock\.json|pnpm-lock\.yaml)$/.test(f));
  const locks = files.map((f) => [f, git('show', `${base}:${f}`)]);
  let exceptionsText = null;
  try {
    exceptionsText = git('show', `${base}:${EXCEPTIONS_FILE}`);
  } catch {
    exceptionsText = null; // the base has no exceptions file
  }
  return { locks, exceptionsText };
}

async function main(paths) {
  if (paths.length === 0) {
    console.error('usage: check-lockfile-age.mjs <lockfile> [<lockfile> ...]');
    process.exit(2);
  }
  let failed = false;
  let exceptions = existsSync(EXCEPTIONS_FILE)
    ? parseExceptions(readFileSync(EXCEPTIONS_FILE, 'utf8'))
    : [];
  if (exceptions.length > 0) {
    const base = process.env.LOCKFILE_BASE;
    if (!base) {
      console.error(
        `${EXCEPTIONS_FILE} has entries: set LOCKFILE_BASE to the base commit (PR base, or the commit before a push)`,
      );
      process.exit(2);
    }
    const b = readBase(base);
    const unproven = unprovenExceptions(exceptions, b.locks, b.exceptionsText);
    if (unproven.length > 0) {
      failed = true;
      for (const u of unproven) console.error(u);
      // An unproven entry grants nothing.
      exceptions = exceptions.filter(
        (e) =>
          !unproven.some((u) => u.includes(`${e.package}@${e.version} claims`)),
      );
    }
  }
  // One registry lookup per name across every lockfile.
  const lookups = new Map();
  const registry = (name) => {
    if (!lookups.has(name)) lookups.set(name, fetchRegistry(name));
    return lookups.get(name);
  };
  for (const path of paths) {
    const packages = parseLockfile(path, readFileSync(path, 'utf8'));
    // Fail closed: a lockfile this parser reads as empty is far more likely
    // misparsed than dependency-free.
    if (packages.length === 0) {
      failed = true;
      console.error(`${path}: no resolved packages found; refusing to pass`);
      continue;
    }
    const problems = await findViolations(
      packages,
      registry,
      new Date(),
      MIN_AGE_DAYS,
      exceptions,
    );
    if (problems.length > 0) {
      failed = true;
      console.error(`${path}: ${problems.length} problem(s):`);
      for (const p of problems) console.error(`  - ${p}`);
    } else {
      console.log(
        `${path}: all ${packages.length} resolved packages are the registry's own and at least ${MIN_AGE_DAYS} days old, or a verified security fix`,
      );
    }
  }
  process.exit(failed ? 1 : 0);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  main(process.argv.slice(2)).catch((error) => {
    console.error(error instanceof Error ? error.message : error);
    process.exit(1);
  });
}
