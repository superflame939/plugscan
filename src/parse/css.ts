import postcss from 'postcss';
import valueParser from 'postcss-value-parser';

export interface CssRef {
  kind: 'import' | 'url';
  url: string;
  line: number;
  column: number;
}

export interface CssParseResult {
  refs: CssRef[];
  error: string | null;
}

/** Older themes open with a `//META{...}*//` line (sometimes with `{}` after it), which is not CSS. Blank it, keeping positions. */
function blankLegacyMeta(text: string): string {
  return text.replace(/^\uFEFF?\/\/META\{[^\r\n]*\}\*\/\/(?:\{\})?(?=\r?\n|$)/, (m) => ' '.repeat(m.length));
}

/** Collect every @import target and url() value in a stylesheet. */
export function parseCss(text: string): CssParseResult {
  let root: postcss.Root;
  try {
    root = postcss.parse(blankLegacyMeta(text));
  } catch (e) {
    return { refs: [], error: (e as Error).message };
  }
  const refs: CssRef[] = [];
  const pushUrls = (value: string, line: number, column: number, kind: CssRef['kind']) => {
    valueParser(value).walk((node) => {
      if (node.type === 'function' && node.value.toLowerCase() === 'url') {
        const inner = node.nodes.length === 1 ? node.nodes[0].value : valueParser.stringify(node.nodes);
        refs.push({ kind, url: inner.trim(), line, column });
        return false;
      }
      if (kind === 'import' && node.type === 'string') {
        refs.push({ kind, url: node.value.trim(), line, column });
      }
      return undefined;
    });
  };
  root.walkAtRules((rule) => {
    if (rule.name.toLowerCase() === 'import') {
      pushUrls(rule.params, rule.source?.start?.line ?? 0, rule.source?.start?.column ?? 0, 'import');
    }
  });
  root.walkDecls((decl) => {
    if (/url\(/i.test(decl.value)) {
      pushUrls(decl.value, decl.source?.start?.line ?? 0, decl.source?.start?.column ?? 0, 'url');
    }
  });
  return { refs, error: null };
}
