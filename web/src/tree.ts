/**
 * The report as a plain tree of elements and text, built without a DOM: the
 * page turns it into elements (dom.ts) and the tests read it as text. Every
 * value is a string child, never markup, because everything shown comes from a
 * pack anyone could have written.
 */
export type Tag =
  | 'article'
  | 'section'
  | 'div'
  | 'p'
  | 'h2'
  | 'h3'
  | 'span'
  | 'strong'
  | 'code'
  | 'dl'
  | 'dt'
  | 'dd'
  | 'ul'
  | 'li'
  | 'a'
  | 'details'
  | 'summary'
  | 'pre';

export type VNode = {
  tag: Tag;
  attrs: Record<string, string>;
  children: (VNode | string)[];
};
export type Child = VNode | string | false | null | undefined;

export function h(
  tag: Tag,
  attrs: Record<string, string> = {},
  ...children: Child[]
): VNode {
  return {
    tag,
    attrs,
    children: children.filter(
      (c): c is VNode | string =>
        typeof c === 'string' || (c !== false && c != null),
    ),
  };
}

const BLOCK: ReadonlySet<Tag> = new Set([
  'article',
  'section',
  'div',
  'p',
  'h2',
  'h3',
  'dl',
  'dt',
  'dd',
  'ul',
  'li',
  'details',
  'summary',
  'pre',
]);

/** The text a reader sees, one line per block element. */
export function toText(node: VNode | string): string {
  if (typeof node === 'string') return node;
  const inner = node.children.map(toText).join('');
  return BLOCK.has(node.tag) ? `\n${inner}\n` : inner;
}
