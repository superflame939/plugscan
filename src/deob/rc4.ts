// The two decoding steps obfuscator.io's string tables use, written out here so that the input's
// own decoder function is never run.

const OBF_B64 = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=';

/** obfuscator.io's base64 uses a lowercase-first alphabet; swapping case gives standard base64. */
function obfBytes(s: string): Buffer | null {
  if (![...s].every((c) => OBF_B64.includes(c))) return null;
  const std = [...s].map((c) => (c >= 'a' && c <= 'z' ? c.toUpperCase() : c >= 'A' && c <= 'Z' ? c.toLowerCase() : c)).join('');
  return Buffer.from(std, 'base64');
}

export function obfBase64(s: string): string | null {
  return obfBytes(s)?.toString('utf8') ?? null;
}

/** RC4 over character codes. The same call encrypts and decrypts. */
export function rc4(data: string, key: string): string {
  const s = Array.from({ length: 256 }, (_, i) => i);
  for (let i = 0, j = 0; i < 256; i++) {
    j = (j + s[i] + key.charCodeAt(i % key.length)) % 256;
    [s[i], s[j]] = [s[j], s[i]];
  }
  const out: string[] = [];
  for (let n = 0, i = 0, j = 0; n < data.length; n++) {
    i = (i + 1) % 256;
    j = (j + s[i]) % 256;
    [s[i], s[j]] = [s[j], s[i]];
    out.push(String.fromCharCode(data.charCodeAt(n) ^ s[(s[i] + s[j]) % 256]));
  }
  return out.join('');
}

/** One entry of an RC4 string table: base64 of UTF-8 of the encrypted text. Null if it isn't that. */
export function obfRc4(s: string, key: string): string | null {
  if (!key) return null;
  const bytes = obfBytes(s);
  if (!bytes) return null;
  try {
    return rc4(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes), key);
  } catch {
    return null; // not valid UTF-8, where the original decoder would throw too
  }
}
