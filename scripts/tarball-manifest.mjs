#!/usr/bin/env node
/**
 * The exact manifest of an npm package tarball (.tgz), and the comparison of
 * two of them. The release workflow uses it when a version is already on npm:
 * the registry's tarball must be, entry for entry, the one the workflow built.
 *
 *   node scripts/tarball-manifest.mjs <a.tgz>                 prints the manifest
 *   node scripts/tarball-manifest.mjs --compare <a.tgz> <b.tgz>
 *       exit 0 when the manifests are identical, 1 (with the differences) when not
 *
 * A manifest lists every tar entry in archive order as one JSON line:
 * {type, path, mode, linkpath, sha256}; sha256 only for regular files.
 * Accepted is only what npm pack writes: ustar headers ("ustar\0" "00") for
 * regular files and directories, each entry's data padded with zero bytes,
 * and an end of two zero blocks followed by nothing but zero bytes. Refused,
 * failing the run: any other entry type (symlinks, hard links, devices, pax
 * extended or global headers, GNU long names...), a header without the
 * ustar magic, a duplicate path, an absolute path or a `..` segment, a bad
 * header checksum, non-zero padding, and a truncated or trailing-data
 * archive. Refusing pax headers keeps a second path syntax, which tar
 * implementations read differently when it is malformed, out of the
 * comparison. Timestamps and owners are not part of the manifest (npm pack
 * fixes them).
 *
 * No dependencies: Node >= 20.
 */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { gunzipSync } from 'node:zlib';

const BLOCK = 512;

function field(header, offset, length) {
  const raw = header.subarray(offset, offset + length);
  const end = raw.indexOf(0);
  return raw.subarray(0, end === -1 ? length : end).toString('utf8');
}

function octal(header, offset, length, what) {
  const text = field(header, offset, length).trim();
  if (!/^[0-7]+$/.test(text)) throw new Error(`bad ${what} field ${JSON.stringify(text)}`);
  return parseInt(text, 8);
}

/** The manifest of a .tgz, as an array of entries. Throws on anything refused above. */
export function manifest(tgz) {
  const tar = gunzipSync(tgz);
  const entries = [];
  const seen = new Set();
  let offset = 0;
  for (;;) {
    if (offset + 2 * BLOCK > tar.length) throw new Error('truncated archive: no end-of-archive marker');
    const header = tar.subarray(offset, offset + BLOCK);
    if (header.every((b) => b === 0)) {
      // End of archive: two zero blocks, then only zero padding.
      if (!tar.subarray(offset).every((b) => b === 0)) throw new Error('data after the end-of-archive marker');
      break;
    }
    const sum = octal(header, 148, 8, 'checksum');
    let computed = 0;
    for (let i = 0; i < BLOCK; i++) computed += i >= 148 && i < 156 ? 0x20 : header[i];
    if (sum !== computed) throw new Error(`bad header checksum at offset ${offset}`);
    if (header.subarray(257, 265).toString('latin1') !== 'ustar\x0000') throw new Error(`no ustar magic at offset ${offset}`);

    const typeflag = String.fromCharCode(header[156]);
    const size = octal(header, 124, 12, 'size');
    const dataStart = offset + BLOCK;
    const dataEnd = dataStart + size;
    offset = dataStart + Math.ceil(size / BLOCK) * BLOCK;
    if (offset > tar.length) throw new Error('truncated entry');
    const data = tar.subarray(dataStart, dataEnd);
    if (!tar.subarray(dataEnd, offset).every((b) => b === 0)) throw new Error(`non-zero padding after the entry at ${dataStart - BLOCK}`);

    const prefix = field(header, 345, 155);
    const name = field(header, 0, 100);
    const path = prefix ? `${prefix}/${name}` : name;
    const linkpath = field(header, 157, 100);

    const type = typeflag === '0' ? 'file' : typeflag === '5' ? 'directory' : null;
    if (type === null) throw new Error(`${path}: entry type ${JSON.stringify(typeflag)} is neither a regular file nor a directory`);
    if (path.startsWith('/') || path.split('/').includes('..')) throw new Error(`${path}: absolute path or .. segment`);
    if (seen.has(path)) throw new Error(`${path}: duplicate entry`);
    seen.add(path);
    if (type === 'directory' && size !== 0) throw new Error(`${path}: directory with data`);
    entries.push({
      type,
      path,
      mode: (octal(header, 100, 8, 'mode') & 0o7777).toString(8).padStart(4, '0'),
      linkpath,
      sha256: type === 'file' ? createHash('sha256').update(data).digest('hex') : null,
    });
  }
  if (entries.length === 0) throw new Error('empty archive');
  return entries;
}

export const lines = (entries) => entries.map((e) => JSON.stringify(e));

/** The differences between two manifests, as lines ('- ' only in a, '+ ' only in b); empty when identical. */
export function compare(a, b) {
  const la = lines(a);
  const lb = lines(b);
  if (la.length === lb.length && la.every((l, i) => l === lb[i])) return [];
  const sb = new Set(lb);
  const sa = new Set(la);
  const diff = [...la.filter((l) => !sb.has(l)).map((l) => `- ${l}`), ...lb.filter((l) => !sa.has(l)).map((l) => `+ ${l}`)];
  return diff.length > 0 ? diff : ['the same entries in a different order'];
}

function main(args) {
  if (args.length === 1 && args[0] !== '--compare') {
    for (const l of lines(manifest(readFileSync(args[0])))) console.log(l);
    return 0;
  }
  if (args.length === 3 && args[0] === '--compare') {
    const diff = compare(manifest(readFileSync(args[1])), manifest(readFileSync(args[2])));
    if (diff.length === 0) {
      console.log(`identical: ${args[1]} and ${args[2]}`);
      return 0;
    }
    console.error(`different: ${args[1]} (-) and ${args[2]} (+)`);
    for (const d of diff) console.error(d);
    return 1;
  }
  console.error('usage: tarball-manifest.mjs <a.tgz> | --compare <a.tgz> <b.tgz>');
  return 2;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  try {
    process.exit(main(process.argv.slice(2)));
  } catch (e) {
    console.error(e instanceof Error ? e.message : e);
    process.exit(1);
  }
}
