#!/usr/bin/env node
// security-fix-check — may a package version younger than 14 days be installed
// as a security fix? (Witnium's minimum package release age rule.) One file,
// two uses: the command below on a workstation, and the module CI lockfile
// checks import (vendored as scripts/security-fix-check.mjs) to re-run the whole check for every
// security-exceptions.json entry. No dependencies: Node >= 20, curl and tar.
//
//   security-fix-check npm cross-spawn 7.0.6 7.1.0
//   security-fix-check pip requests 2.32.3 2.32.4
//   (ecosystem, package, the version locked now, the candidate fix)
//
// Gate (all required; otherwise the 14-day rule applies):
//   1. a GitHub-reviewed, not withdrawn advisory of severity high or critical,
//      for this ecosystem and package, affects the locked version and names the
//      candidate as its first patched version;
//   2. the candidate was published before GitHub reviewed that advisory;
//   3. OSV does not list it as malicious (MAL- entries); an OSV failure fails.
// No wait, if also:
//   4. npm: no new or changed install hooks (preinstall, install, postinstall;
//      not prepare, which npm does not run for a registry install) and no new
//      dependencies (dependencies, optional or peer) against the locked
//      version: those are what a hijacked release adds, so they always wait;
//   5. its build provenance names the advisory's repository and its subject is
//      exactly this tarball (npm: the registry's provenance attestation, whose
//      Sigstore signature registry.npmjs.org verified at publish; that registry
//      is the trust root, the signature is not re-verified here. PyPI: the
//      Trusted Publisher attestation), or (npm, without provenance) the tarball,
//      checked against the registry's integrity hash, is file-for-file
//      identical to the repository at the release tag.
// Otherwise: allowed once the candidate is 72 hours old.
//
// Exit 0 = allowed now (or no exception needed), 2 = allowed from the printed
// time, 1 = not allowed, 64 = usage. Downloads go to fresh temporary
// directories; nothing from them is executed.

import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync, lstatSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join, normalize, relative, sep } from 'node:path';
import { pathToFileURL } from 'node:url';

const HOUR = 3600_000;
export const WAIT_HOURS = 72;
export const MIN_AGE_DAYS = 14;
const SEVERITIES = new Set(['critical', 'high']);
const ATTEMPTS = 3;

// ---------------------------------------------------------------- versions

/** npm: SemVer 2.0.0 precedence; pip: plain release segments only (1.2.3). */
function parseVersion(eco, v) {
  if (eco === 'npm') {
    const m = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$/.exec(v);
    if (!m) throw new Error(`not a SemVer version: ${v}`);
    return { release: [+m[1], +m[2], +m[3]], pre: m[4] ? m[4].split('.') : null };
  }
  if (!/^\d+(\.\d+)*$/.test(v)) {
    throw new Error(`only plain release versions (1.2.3) are compared for pip, not ${v}: decide by hand`);
  }
  return { release: v.split('.').map(Number), pre: null };
}

export function compareVersions(eco, a, b) {
  const x = parseVersion(eco, a);
  const y = parseVersion(eco, b);
  const n = Math.max(x.release.length, y.release.length);
  for (let i = 0; i < n; i++) {
    const d = (x.release[i] ?? 0) - (y.release[i] ?? 0);
    if (d !== 0) return d;
  }
  if (x.pre === null && y.pre === null) return 0;
  if (x.pre === null) return 1;
  if (y.pre === null) return -1;
  for (let i = 0; i < Math.max(x.pre.length, y.pre.length); i++) {
    if (x.pre[i] === undefined) return -1;
    if (y.pre[i] === undefined) return 1;
    const nx = /^\d+$/.test(x.pre[i]);
    const ny = /^\d+$/.test(y.pre[i]);
    if (nx && ny) {
      const d = Number(x.pre[i]) - Number(y.pre[i]);
      if (d !== 0) return d;
    } else if (nx !== ny) {
      return nx ? -1 : 1;
    } else if (x.pre[i] !== y.pre[i]) {
      return x.pre[i] < y.pre[i] ? -1 : 1;
    }
  }
  return 0;
}

/** A GHSA vulnerable_version_range: comparators joined by commas ("< 7.1.0", ">= 7.0.0, < 7.1.0", "= 1.2.3"). */
export function inAdvisoryRange(eco, v, range) {
  return range.split(',').every((part) => {
    const m = /^\s*(>=|<=|>|<|=)\s*(\S+)\s*$/.exec(part);
    if (!m) throw new Error(`cannot read advisory range "${range}": decide by hand`);
    const c = compareVersions(eco, v, m[2]);
    switch (m[1]) {
      case '>=': return c >= 0;
      case '>': return c > 0;
      case '<=': return c <= 0;
      case '<': return c < 0;
      default: return c === 0;
    }
  });
}

// ---------------------------------------------------------------- fetching

function githubToken() {
  if (process.env.GITHUB_TOKEN) return process.env.GITHUB_TOKEN;
  try {
    return execFileSync('gh', ['auth', 'token'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim() || null;
  } catch {
    return null;
  }
}

/** JSON from `url`; null for a 404 only where `allow404` says a missing answer means "none". */
async function getJson(url, init = {}, { allow404 = false } = {}) {
  let last;
  for (let attempt = 1; attempt <= ATTEMPTS; attempt++) {
    try {
      const res = await fetch(url, { ...init, headers: { 'user-agent': 'security-fix-check', accept: 'application/json', ...init.headers } });
      if (res.status === 404 && allow404) return null;
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return await res.json();
    } catch (e) {
      last = e;
      await new Promise((r) => setTimeout(r, 500 * attempt));
    }
  }
  throw new Error(`${url}: ${last?.message ?? last}`);
}

function github(path) {
  const token = githubToken();
  // A 404 is "none": no advisory or no such tag, both of which refuse.
  return getJson(`https://api.github.com${path}`, {
    headers: { accept: 'application/vnd.github+json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
  }, { allow404: true });
}

/** sha512-<base64> (an npm integrity) as hex. */
function integrityHex(integrity) {
  const m = /^sha512-([A-Za-z0-9+/=]+)$/.exec(integrity ?? '');
  if (!m) throw new Error(`not a sha512 integrity: ${integrity}`);
  return Buffer.from(m[1], 'base64').toString('hex');
}

// ---------------------------------------------------------------- the check

/**
 * @returns {Promise<{ verdict: 'no-exception-needed'|'allowed-now'|'allowed-after'|'not-allowed',
 *   reason?: string, basis?: string, advisory?: string, published?: string, allowedFrom?: string,
 *   expires?: string, notes: string[] }>}
 */
export async function checkSecurityFix({ ecosystem: eco, pkg, from, to, now = new Date() }) {
  if (eco !== 'npm' && eco !== 'pip') throw new Error(`unsupported ecosystem ${eco}`);
  const notes = [];
  const no = (reason) => ({ verdict: 'not-allowed', reason, notes });

  // registry metadata
  let published;
  let meta = null;
  let fromMeta = null;
  if (eco === 'npm') {
    const doc = await getJson(`https://registry.npmjs.org/${pkg.replace('/', '%2f')}`, {}, { allow404: true });
    if (!doc?.time?.[to] || !doc.versions?.[to]) return no(`${pkg}@${to} is not on the npm registry`);
    published = new Date(doc.time[to]);
    meta = doc.versions[to];
    fromMeta = doc.versions[from] ?? null;
  } else {
    const doc = await getJson(`https://pypi.org/pypi/${encodeURIComponent(pkg)}/${encodeURIComponent(to)}/json`, {}, { allow404: true });
    const times = (doc?.urls ?? []).map((u) => new Date(u.upload_time_iso_8601)).sort((x, y) => x - y);
    if (times.length === 0) return no(`${pkg}==${to} has no files on PyPI`);
    // pip may install any of the files: the newest upload decides the age.
    published = times[times.length - 1];
    meta = doc;
  }
  if (now.getTime() - published.getTime() >= MIN_AGE_DAYS * 24 * HOUR) {
    return { verdict: 'no-exception-needed', published: published.toISOString(), notes };
  }

  // 1. the advisory
  const ghEco = eco === 'npm' ? 'npm' : 'pip';
  const list = (await github(`/advisories?ecosystem=${ghEco}&affects=${encodeURIComponent(pkg)}&type=reviewed&per_page=100`)) ?? [];
  const candidates = [];
  for (const a of list) {
    if (a.type !== 'reviewed' || a.withdrawn_at || !SEVERITIES.has(a.severity)) continue;
    for (const v of a.vulnerabilities ?? []) {
      if (v.package?.ecosystem !== ghEco) continue;
      const same = eco === 'npm' ? v.package.name === pkg : v.package.name.toLowerCase() === pkg.toLowerCase();
      if (!same || v.first_patched_version !== to || !v.vulnerable_version_range) continue;
      if (!inAdvisoryRange(eco, from, v.vulnerable_version_range)) continue;
      candidates.push(a);
    }
  }
  if (candidates.length === 0) {
    return no(`no GitHub-reviewed, not withdrawn, high/critical advisory affects ${pkg} ${from} and names ${to} as its first patched version`);
  }

  // 2. ordering
  const advisory = candidates.find((a) => published < new Date(a.github_reviewed_at));
  if (!advisory) {
    return no(`${to} was published (${published.toISOString()}) after GitHub reviewed every advisory naming it (${candidates.map((a) => `${a.ghsa_id} ${a.github_reviewed_at}`).join(', ')})`);
  }
  notes.push(`advisory ${advisory.ghsa_id} (${advisory.severity}, reviewed ${advisory.github_reviewed_at}); ${to} published ${published.toISOString()}`);
  const repoUrl = (advisory.source_code_location ?? '').replace(/\.git$/, '').replace(/\/$/, '');
  const repo = /^https:\/\/github\.com\/([^/]+\/[^/]+)$/.exec(repoUrl)?.[1] ?? null;

  // 3. OSV
  const osv = await getJson('https://api.osv.dev/v1/query', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ version: to, package: { name: pkg, ecosystem: eco === 'npm' ? 'npm' : 'PyPI' } }),
  });
  const mal = (osv?.vulns ?? []).filter((v) => String(v.id).startsWith('MAL-'));
  if (mal.length) return no(`OSV lists ${pkg}@${to} as malicious: ${mal.map((v) => v.id).join(', ')}`);

  // 4. install hooks and dependencies (npm): any addition rules out the no-wait path
  const mustWait = [];
  if (eco === 'npm') {
    if (!fromMeta) return no(`${pkg}@${from} is not on the registry: install hooks and dependencies cannot be compared`);
    const hooks = ['preinstall', 'install', 'postinstall'];
    const changed = hooks.filter((h) => (meta.scripts?.[h] ?? null) !== (fromMeta.scripts?.[h] ?? null) && meta.scripts?.[h]);
    if (changed.length) mustWait.push(`${to} adds or changes install hooks: ${changed.join(', ')}`);
    if (meta.hasInstallScript && !fromMeta.hasInstallScript) mustWait.push(`${to} has an install script (binding.gyp or hooks) that ${from} has not`);
    const deps = (m) => new Set(Object.keys({ ...m.dependencies, ...m.optionalDependencies, ...m.peerDependencies }));
    const before = deps(fromMeta);
    const added = [...deps(meta)].filter((d) => !before.has(d));
    if (added.length) mustWait.push(`${to} adds dependencies: ${added.join(', ')} (each must itself pass the 14-day rule)`);
    notes.push(...mustWait);
  }

  // 5. provenance, or the tarball against the release tag
  let basis = null;
  if (eco === 'npm') {
    if (mustWait.length === 0 && meta.dist?.attestations?.url && repo) {
      try {
        const att = await getJson(meta.dist.attestations.url);
        const prov = (att?.attestations ?? []).find((x) => /slsa\.dev\/provenance/.test(x.predicateType ?? ''));
        const st = prov && JSON.parse(Buffer.from(prov.bundle.dsseEnvelope.payload, 'base64').toString('utf8'));
        const subject = (st?.subject ?? []).find((s) => decodeURIComponent(s.name ?? '') === `pkg:npm/${pkg}@${to}`);
        const wf = st?.predicate?.buildDefinition?.externalParameters?.workflow;
        const builtFrom = (wf?.repository ?? '').replace(/\.git$/, '');
        if (!subject || subject.digest?.sha512 !== integrityHex(meta.dist.integrity)) {
          notes.push('provenance subject does not match this tarball');
        } else if (builtFrom.toLowerCase() !== `https://github.com/${repo}`.toLowerCase()) {
          notes.push(`provenance names ${builtFrom || 'no repository'}, not the advisory's ${repoUrl}`);
        } else {
          basis = 'provenance';
          notes.push(`provenance: built by ${builtFrom} (${wf.path} at ${wf.ref}), subject = this tarball`);
        }
      } catch (e) {
        notes.push(`provenance unreadable: ${e.message}`);
      }
    }
    if (mustWait.length === 0 && !basis && repo) {
      const r = await compareTarballToTag(pkg, to, meta, repo);
      notes.push(r.note);
      if (r.ok) basis = 'tag-match';
    }
    if (!basis && !repo) notes.push(`the advisory names no GitHub repository (${repoUrl || 'none'})`);
  } else if (repo) {
    // Every file pip may install needs a Trusted Publisher attestation from the advisory's repository.
    const missing = [];
    for (const file of meta.urls) {
      try {
        const prov = await getJson(`https://pypi.org/integrity/${encodeURIComponent(pkg)}/${encodeURIComponent(to)}/${encodeURIComponent(file.filename)}/provenance`, { headers: { accept: 'application/vnd.pypi.integrity.v1+json' } });
        const pub = prov?.attestation_bundles?.[0]?.publisher;
        if (!pub?.repository || `https://github.com/${pub.repository}`.toLowerCase() !== `https://github.com/${repo}`.toLowerCase()) missing.push(file.filename);
      } catch {
        missing.push(file.filename);
      }
    }
    if (missing.length === 0) {
      basis = 'provenance';
      notes.push(`provenance: all ${meta.urls.length} files attested by a Trusted Publisher in ${repo}`);
    } else {
      notes.push(`no Trusted Publisher provenance from ${repo} for: ${missing.join(', ')}`);
    }
  }

  const expires = new Date(published.getTime() + MIN_AGE_DAYS * 24 * HOUR).toISOString().slice(0, 10);
  const allowedFrom = new Date(published.getTime() + WAIT_HOURS * HOUR);
  const base = { advisory: advisory.ghsa_id, published: published.toISOString(), expires, notes };
  if (basis) return { verdict: 'allowed-now', basis, ...base };
  return { verdict: now >= allowedFrom ? 'allowed-now' : 'allowed-after', basis: 'wait-72h', allowedFrom: allowedFrom.toISOString(), ...base };
}

/**
 * The npm tarball (checked against the registry's integrity) against the
 * repository at the release tag: every published file must exist there
 * byte-identical, package.json included.
 */
async function compareTarballToTag(name, version, m, repoPath) {
  const tags = [`v${version}`, version, `${name}@${version}`];
  let tag = null;
  for (const t of tags) {
    if (await github(`/repos/${repoPath}/git/ref/tags/${encodeURIComponent(t)}`)) { tag = t; break; }
  }
  if (!tag) return { ok: false, note: `no release tag ${tags.join(' / ')} in ${repoPath}` };
  const subdir = typeof m.repository === 'object' && m.repository.directory ? normalize(m.repository.directory) : '.';
  if (isAbsolute(subdir) || subdir === '..' || subdir.startsWith(`..${sep}`)) {
    return { ok: false, note: `repository.directory ${m.repository.directory} leaves the repository` };
  }
  const work = mkdtempSync(join(tmpdir(), 'security-fix-check-'));
  try {
    const tgz = join(work, 'package.tgz');
    const npmDir = join(work, 'npm');
    const srcDir = join(work, 'src');
    execFileSync('mkdir', ['-p', npmDir, srcDir]);
    execFileSync('curl', ['-sfL', '-o', tgz, m.dist.tarball]);
    const digest = createHash('sha512').update(readFileSync(tgz)).digest('hex');
    if (digest !== integrityHex(m.dist.integrity)) return { ok: false, note: 'the downloaded tarball does not match the registry integrity' };
    execFileSync('tar', ['-xzf', tgz, '-C', npmDir]);
    execFileSync('sh', ['-c', 'curl -sfL "$1" | tar -xzf - -C "$2" --strip-components 1', 'sh', `https://codeload.github.com/${repoPath}/tar.gz/refs/tags/${encodeURIComponent(tag)}`, srcDir]);
    const top = readdirSync(npmDir);
    if (top.length !== 1) return { ok: false, note: 'unexpected tarball layout' };
    const pkgRoot = join(npmDir, top[0]);
    // Real paths: a symlink in the tag must not lead the comparison outside
    // the repository (back to the npm tarball, say).
    const realSrc = realpathSync(srcDir);
    const inRepo = (p) => p === realSrc || p.startsWith(realSrc + sep);
    const srcRoot = join(srcDir, subdir);
    if (!existsSync(srcRoot) || !inRepo(realpathSync(srcRoot))) return { ok: false, note: 'repository.directory leaves the repository' };
    const files = [];
    const walk = (d) => {
      for (const f of readdirSync(d)) {
        const p = join(d, f);
        const st = lstatSync(p);
        if (st.isSymbolicLink()) throw new Error(`the tarball contains a symlink: ${relative(pkgRoot, p)}`);
        if (st.isDirectory()) walk(p); else files.push(relative(pkgRoot, p));
      }
    };
    try {
      walk(pkgRoot);
    } catch (e) {
      return { ok: false, note: e.message };
    }
    const differ = files.filter((f) => {
      const there = join(srcRoot, f);
      if (!existsSync(there)) return true;
      const real = realpathSync(there);
      return !inRepo(real) || !readFileSync(real).equals(readFileSync(join(pkgRoot, f)));
    });
    if (differ.length) {
      return { ok: false, note: `tarball differs from ${repoPath}@${tag} in ${differ.length} of ${files.length} files: ${differ.slice(0, 5).join(', ')}${differ.length > 5 ? ', …' : ''}` };
    }
    return { ok: true, note: `tarball (registry integrity checked): all ${files.length} files identical to ${repoPath}@${tag}` };
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------- command

async function main(argv) {
  const [eco, pkg, from, to] = argv;
  if (!['npm', 'pip'].includes(eco) || !pkg || !from || !to) {
    console.error('usage: security-fix-check <npm|pip> <package> <locked-version> <candidate-version>');
    return 64;
  }
  const r = await checkSecurityFix({ ecosystem: eco, pkg, from, to });
  for (const n of r.notes) console.log(`- ${n}`);
  if (r.verdict === 'no-exception-needed') {
    console.log(`NO EXCEPTION NEEDED: ${pkg}@${to} was published ${r.published}, more than ${MIN_AGE_DAYS} days ago. Install it normally.`);
    return 0;
  }
  if (r.verdict === 'not-allowed') {
    console.log(`NOT ALLOWED: ${r.reason}\nThe ${MIN_AGE_DAYS}-day rule applies.`);
    return 1;
  }
  const entry = { ecosystem: eco, package: pkg, from, version: to, advisory: r.advisory, basis: r.basis, checkedAt: new Date().toISOString(), expires: r.expires };
  console.log(r.verdict === 'allowed-now' ? `\nALLOWED NOW (${r.basis}).` : `\nALLOWED FROM ${r.allowedFrom} (${WAIT_HOURS} hours after publishing); not before.`);
  console.log(`\nsecurity-exceptions.json entry (remove after ${r.expires}):\n${JSON.stringify(entry, null, 2)}`);
  return r.verdict === 'allowed-now' ? 0 : 2;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href || process.argv[1]?.endsWith('/security-fix-check')) {
  main(process.argv.slice(2)).then((code) => process.exit(code), (e) => {
    console.error(e instanceof Error ? e.message : e);
    process.exit(1);
  });
}
