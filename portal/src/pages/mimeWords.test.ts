import { describe, expect, it } from 'vitest';
import { decodeMimeWords } from './mimeWords';

describe('decodeMimeWords', () => {
  it('decodes B and Q words and joins adjacent ones', () => {
    expect(decodeMimeWords('=?UTF-8?B?SGVsbG8gd8O2cmxk?=')).toBe('Hello wörld');
    expect(decodeMimeWords('=?ISO-8859-1?Q?Caf=E9_cr=E8me?=')).toBe('Café crème');
    expect(decodeMimeWords('=?UTF-8?Q?a?= =?UTF-8?Q?b?= c')).toBe('ab c');
    expect(decodeMimeWords('Re: =?utf-8?q?Rechnung_f=C3=BCr_Mai?=')).toBe('Re: Rechnung für Mai');
  });

  it('leaves plain and broken values alone', () => {
    expect(decodeMimeWords('plain subject')).toBe('plain subject');
    expect(decodeMimeWords('=?x-unknown?B?SGk=?=')).toBe('=?x-unknown?B?SGk=?=');
    expect(decodeMimeWords('=?UTF-8?B?not base64!?=')).toBe('=?UTF-8?B?not base64!?=');
  });
});
