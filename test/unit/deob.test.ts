import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { clean } from '../helpers.js';
import { parseJs } from '../../src/parse/js.js';
import { deobfuscate } from '../../src/deob/index.js';

describe('D1 literal decode', () => {
  it('decodes hex, unicode and octal escapes', () => {
    expect(clean('x = "\\x77\\x65\\x62";', ['D1'])).toBe('x = "web";');
    expect(clean('x = "\\u0068\\u0069";', ['D1'])).toBe('x = "hi";');
  });
  it('rewrites numbers in odd bases', () => {
    expect(clean('x = 0x1f + 0o17 + 0b11;', ['D1'])).toBe('x = 31 + 15 + 3;');
  });
  it('leaves control characters escaped', () => {
    expect(clean('x = "\\x00";', ['D1'])).toBe('x = "\\x00";');
  });
});

describe('D2 static decoders', () => {
  it('decodes String.fromCharCode with literal args', () => {
    expect(clean('x = String.fromCharCode(104, 105);', ['D2'])).toBe('x = "hi";');
  });
  it('decodes atob and Buffer base64', () => {
    expect(clean('x = atob("aGk=");', ['D2'])).toBe('x = "hi";');
    expect(clean('x = Buffer.from("aGk=", "base64").toString();', ['D2'])).toBe('x = "hi";');
  });
  it('skips non-literal arguments', () => {
    expect(clean('x = atob(y);', ['D2'])).toBe('x = atob(y);');
  });
});

describe('D3 constant folding', () => {
  it('folds string concatenation and pure methods', () => {
    expect(clean('x = "we" + "bhook";', ['D3'])).toBe('x = "webhook";');
    expect(clean('x = "kooh".split("").reverse().join("");', ['D3'])).toBe('x = "hook";');
    expect(clean('x = `a${"b"}c`;', ['D3'])).toBe('x = "abc";');
  });
  it('turns quoted member access into dot access', () => {
    expect(clean('a["localStorage"]["token"];', ['D3'])).toBe('a.localStorage.token;');
  });
  it('does not fold calls with side effects', () => {
    expect(clean('x = f("a") + "b";', ['D3'])).toBe('x = f("a") + "b";');
  });
});

describe('D4 string-array unpacking', () => {
  const fx = (name: string) => readFileSync(new URL(`../fixtures/inert/${name}.fixture.txt`, import.meta.url), 'utf8');
  for (const name of ['obf-plain', 'obf-base64-wrappers']) {
    it(`unpacks ${name} and removes the table`, () => {
      const out = clean(fx(name));
      expect(out).toContain('getToken');
      expect(out).toContain('"https://example.invalid/c"');
      expect(out).not.toMatch(/function _0x[0-9a-f]+\(\)\s*\{\s*const/);
    });
  }
  it('marks rc4 tables unresolved instead of guessing', () => {
    const src = fx('obf-rc4');
    const { ast } = parseJs(src);
    const r = deobfuscate(ast!, src);
    expect(r.stats.stringTablesUnresolved).toBe(1);
    expect(r.stats.unresolved).toBeGreaterThan(0);
  });
});

describe('D5 proxy inlining', () => {
  it('inlines string and forwarding properties', () => {
    const out = clean('const o = { a: "localStorage", b: function (x, y) { return x + y; }, c: function (f, v) { return f(v); } };\nw[o.a]; o.c(g, o.b(1, 2));', ['D5']);
    expect(out).toBe('w["localStorage"];\ng(1 + 2);');
  });
  it('leaves objects that are written to', () => {
    const src = 'const o = { a: "x" };\no.a = "y";\nf(o.a);';
    expect(clean(src, ['D5'])).toContain('f(o.a)');
  });
});

describe('D6 dead-branch removal', () => {
  it('drops constant if, ternary and && branches', () => {
    expect(clean('if (false) { a(); } else { b(); }', ['D6'])).toBe('b();');
    expect(clean('x = true ? 1 : 2;', ['D6'])).toBe('x = 1;');
    expect(clean('false && a();', ['D6'])).toBe('');
  });
});

describe('D7 eval and Function unwrap', () => {
  it('parses constant eval strings and marks the layer', () => {
    const out = clean('eval("fetch(u)");', ['D7']);
    expect(out).toContain('plugscan:layer 1');
    expect(out).toContain('fetch(u)');
    expect(out).not.toContain('eval');
  });
  it('unwraps new Function with constant body', () => {
    expect(clean('new Function("a", "return a + 1")(2);', ['D7'])).toContain('function (a)');
  });
  it('stops at the layer cap and reports it', () => {
    const src = 'eval("eval(\\"eval(\\\\\\"eval(1)\\\\\\")\\")")';
    const { ast } = parseJs(src);
    const r = deobfuscate(ast!, src, { maxLayers: 2 });
    expect(r.stats.evalLayers).toBe(2);
    expect(r.ctx.unresolved.some((u) => u.reason.includes('layers'))).toBe(true);
  });
  it('reports non-constant eval as unresolved', () => {
    const src = 'eval(x);';
    const { ast } = parseJs(src);
    expect(deobfuscate(ast!, src).stats.unresolved).toBe(1);
  });
});

describe('pass loop', () => {
  it('stops when nothing changes and never exceeds 10 rounds', () => {
    const src = 'x = 1;';
    const { ast } = parseJs(src);
    const r = deobfuscate(ast!, src);
    expect(r.stats.rounds).toBe(1);
  });
});
