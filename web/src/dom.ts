/**
 * Elements with text content only: everything shown comes from a pack anyone
 * could have written, so nothing is ever parsed as HTML.
 */
import type { VNode } from './tree.js';

export type Child = Node | string | false | null | undefined;

export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: Record<string, string> = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  for (const c of children) if (c) e.append(c);
  return e;
}

/** A report tree as elements; strings become text nodes. */
export function toDom(node: VNode | string): Node | string {
  if (typeof node === 'string') return node;
  return el(node.tag, node.attrs, ...node.children.map(toDom));
}
