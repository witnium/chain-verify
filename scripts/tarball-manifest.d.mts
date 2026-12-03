export type ManifestEntry = {
  type: 'file' | 'directory';
  path: string;
  mode: string;
  linkpath: string;
  sha256: string | null;
};
export function manifest(tgz: Uint8Array): ManifestEntry[];
export function lines(entries: ManifestEntry[]): string[];
export function compare(a: ManifestEntry[], b: ManifestEntry[]): string[];
