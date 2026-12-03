/**
 * scripts/tarball-manifest.mjs, which the release workflow uses to prove that
 * a version already on npm is exactly the tarball the workflow built.
 */
import { gzipSync } from 'zlib';
import { compare, manifest } from '../scripts/tarball-manifest.mjs';

type Entry = { path: string; type?: string; mode?: number; data?: string; linkpath?: string; pax?: Record<string, string> };

function header(path: string, type: string, mode: number, size: number, linkpath = ''): Buffer {
  const h = Buffer.alloc(512);
  h.write(path, 0, 100, 'utf8');
  h.write(mode.toString(8).padStart(7, '0') + '\0', 100, 'ascii');
  h.write('0000000\0', 108, 'ascii');
  h.write('0000000\0', 116, 'ascii');
  h.write(size.toString(8).padStart(11, '0') + '\0', 124, 'ascii');
  h.write('14350000000\0', 136, 'ascii');
  h.write(type, 156, 'ascii');
  h.write(linkpath, 157, 100, 'utf8');
  h.write('ustar\0' + '00', 257, 'ascii');
  return reseal(h);
}

function reseal(h: Buffer): Buffer {
  h.fill(0x20, 148, 156);
  let sum = 0;
  for (const b of h) sum += b;
  h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 'ascii');
  return h;
}

function withPrefix(h: Buffer, prefix: string): Buffer {
  h.write(prefix, 345, 155, 'utf8');
  return reseal(h);
}

function block(data: Buffer): Buffer {
  return Buffer.concat([data, Buffer.alloc((512 - (data.length % 512)) % 512)]);
}

function tgz(entries: Entry[]): Buffer {
  const parts: Buffer[] = [];
  for (const e of entries) {
    if (e.pax) {
      const body = Buffer.from(
        Object.entries(e.pax)
          .map(([k, v]) => {
            const rest = ` ${k}=${v}\n`;
            let len = rest.length + 1;
            while (`${len}${rest}`.length !== len) len++;
            return `${len}${rest}`;
          })
          .join(''),
      );
      parts.push(header('PaxHeader', 'x', 0o644, body.length), block(body));
    }
    const data = Buffer.from(e.data ?? '');
    parts.push(header(e.path, e.type ?? '0', e.mode ?? 0o644, data.length, e.linkpath), block(data));
  }
  parts.push(Buffer.alloc(1024));
  return gzipSync(Buffer.concat(parts));
}

const base: Entry[] = [
  { path: 'package/package.json', data: '{"name":"x"}' },
  { path: 'package/dist/cli.js', mode: 0o755, data: '#!/usr/bin/env node\n' },
];

describe('tarball manifest', () => {
  it('lists type, path, mode, link target and SHA-256 of every entry', () => {
    expect(manifest(tgz(base))).toEqual([
      { type: 'file', path: 'package/package.json', mode: '0644', linkpath: '', sha256: expect.stringMatching(/^[0-9a-f]{64}$/) },
      { type: 'file', path: 'package/dist/cli.js', mode: '0755', linkpath: '', sha256: expect.stringMatching(/^[0-9a-f]{64}$/) },
    ]);
  });

  it('finds two builds of the same entries identical', () => {
    expect(compare(manifest(tgz(base)), manifest(tgz(base)))).toEqual([]);
  });

  it.each([
    ['content', [base[0]!, { ...base[1]!, data: '#!/usr/bin/env node\n// changed\n' }]],
    ['mode', [base[0]!, { ...base[1]!, mode: 0o644 }]],
    ['an extra file', [...base, { path: 'package/extra.js', data: '' }]],
    ['a missing file', [base[0]!]],
    ['a directory entry', [...base, { path: 'package/dist/', type: '5' }]],
    ['order', [base[1]!, base[0]!]],
  ])('finds a difference in %s', (_what, other) => {
    expect(compare(manifest(tgz(base)), manifest(tgz(other as Entry[])))).not.toEqual([]);
  });

  it('reads a long path from the ustar prefix field', () => {
    const t = gzipSync(Buffer.concat([withPrefix(header('f.js', '0', 0o644, 1), 'package/' + 'd/'.repeat(40) + 'e'), block(Buffer.from('x')), Buffer.alloc(1024)]));
    expect(manifest(t)[0]!.path).toBe(`package/${'d/'.repeat(40)}e/f.js`);
  });

  it('refuses pax headers, well-formed or not', () => {
    expect(() => manifest(tgz([{ path: 'short', data: 'x', pax: { path: 'package/a' } }]))).toThrow(/neither a regular file nor a directory/);
    // A record ending in 'X' instead of '\n': npm's tar ignores it, a lax parser applies it.
    const malformed = Buffer.from('18 path=package/aX');
    const t = gzipSync(Buffer.concat([header('PaxHeader', 'x', 0o644, malformed.length), block(malformed), header('short', '0', 0o644, 0), Buffer.alloc(1024)]));
    expect(() => manifest(t)).toThrow(/neither a regular file nor a directory/);
  });

  it.each([
    ['a symlink', [...base, { path: 'package/link', type: '2', linkpath: '../../etc/passwd' }], /neither a regular file nor a directory/],
    ['a hard link', [...base, { path: 'package/hard', type: '1', linkpath: 'package/package.json' }], /neither a regular file nor a directory/],
    ['a global pax header', [{ path: 'g', type: 'g', data: '' }, ...base], /neither a regular file nor a directory/],
    ['a duplicate path', [...base, base[0]!], /duplicate entry/],
    ['a .. segment', [...base, { path: 'package/../x', data: '' }], /\.\. segment/],
    ['an absolute path', [...base, { path: '/x', data: '' }], /absolute path/],
  ])('refuses %s', (_what, entries, error) => {
    expect(() => manifest(tgz(entries as Entry[]))).toThrow(error);
  });

  it('refuses an archive that ends with one zero block', () => {
    const t = gzipSync(Buffer.concat([header('package/a', '0', 0o644, 0), Buffer.alloc(512)]));
    expect(() => manifest(t)).toThrow(/no end-of-archive marker/);
  });

  it('refuses data in the padding after an entry', () => {
    const padded = block(Buffer.from('x'));
    padded[100] = 0x41;
    const t = gzipSync(Buffer.concat([header('package/a', '0', 0o644, 1), padded, Buffer.alloc(1024)]));
    expect(() => manifest(t)).toThrow(/non-zero padding/);
  });

  it('refuses data after the end-of-archive marker', () => {
    const t = gzipSync(Buffer.concat([header('package/a', '0', 0o644, 0), Buffer.alloc(1024), Buffer.from('x')]));
    expect(() => manifest(t)).toThrow(/after the end-of-archive marker/);
  });

  it('refuses a header without the ustar magic', () => {
    const h = header('package/a', '0', 0o644, 0);
    h.write('\0'.repeat(8), 257, 'latin1');
    reseal(h);
    expect(() => manifest(gzipSync(Buffer.concat([h, Buffer.alloc(1024)])))).toThrow(/no ustar magic/);
  });

  it('refuses a truncated archive', () => {
    const t = gzipSync(Buffer.concat([header('package/a', '0', 0o644, 1000)]));
    expect(() => manifest(t)).toThrow(/truncated/);
  });
});
