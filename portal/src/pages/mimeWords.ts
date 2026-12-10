/**
 * Decodes RFC 2047 encoded words (=?UTF-8?B?…?= / =?ISO-8859-1?Q?…?=) for display. The API
 * returns header values as written (9d); decoding is left to the UI. Anything that doesn't
 * decode is shown as-is.
 */
export function decodeMimeWords(value: string): string {
  if (!value.includes('=?')) return value;
  // Whitespace between two adjacent encoded words is not part of the text.
  const joined = value.replace(/(\?=)\s+(=\?)/g, '$1$2');
  return joined.replace(/=\?([^?]+)\?([bBqQ])\?([^?]*)\?=/g, (whole, charset: string, enc: string, text: string) => {
    try {
      const bytes = enc.toUpperCase() === 'B' ? base64Bytes(text) : qBytes(text);
      return new TextDecoder(charset.split('*')[0].toLowerCase(), { fatal: true }).decode(bytes);
    } catch {
      return whole;
    }
  });
}

function base64Bytes(s: string): Uint8Array {
  const bin = atob(s);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

function qBytes(s: string): Uint8Array {
  const out: number[] = [];
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '_') out.push(0x20);
    else if (c === '=' && /^[0-9A-Fa-f]{2}$/.test(s.slice(i + 1, i + 3))) {
      out.push(parseInt(s.slice(i + 1, i + 3), 16));
      i += 2;
    } else out.push(c.charCodeAt(0) & 0xff);
  }
  return new Uint8Array(out);
}
