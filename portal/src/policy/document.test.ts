import { describe, expect, it } from 'vitest';
import {
  convert, formatOf, hasYamlComments, JsonDocumentAdapter, newPolicyTemplate, openDocument, ParseError,
  YamlDocumentAdapter,
} from './document';

const YAML_FIXTURE = `# Acme's policy — owned by the mail team
customerId: acme_corp
version: 3

scanning:
  clamav:
    enabled: true   # never turn this off
    timeout: PT10S
  presidio:
    enabled: true
    entities: [CREDIT_CARD, US_SSN]
    confidenceThreshold: 0.6

rules:
  # Malware is always rejected
  - name: block-malware
    condition: MALWARE_FOUND
    action: REJECT
    rejectMessage: 'Malware detected'
  - name: quarantine-pii
    condition: PII_DETECTED
    action: QUARANTINE

relay:
  upstreamHost: mx.acme.example   # Exchange Online
  upstreamPort: 25

webhook:
  url: https://hooks.acme.example/smtp
  secret: s3cret

domains:
  inbound: [acme.example, acme.test]
`;

const JSON_FIXTURE = `{
  "relay": {
    "upstreamPort": 25,
    "upstreamHost": "mx.acme.example"
  },
  "customerId": "acme_corp",
  "rules": [
    {
      "name": "block-malware",
      "condition": "MALWARE_FOUND",
      "action": "REJECT"
    }
  ],
  "webhook": {
    "url": "https://hooks.acme.example/smtp",
    "secret": "s3cret"
  },
  "limits": {
    "maxMessageBytes": 1000
  }
}
`;

/** Lines that differ between two texts, as [before, after] pairs (same line count assumed). */
function changedLines(a: string, b: string): [string, string][] {
  const x = a.split('\n');
  const y = b.split('\n');
  expect(y.length).toBe(x.length);
  return x.flatMap((l, i) => (l === y[i] ? [] : [[l, y[i]] as [string, string]]));
}

describe('YamlDocumentAdapter', () => {
  it('saves an unchanged document byte-for-byte', () => {
    const doc = new YamlDocumentAdapter(YAML_FIXTURE);
    expect(doc.dirty).toBe(false);
    expect(doc.toString()).toBe(YAML_FIXTURE);
    // Setting a field to its current value is not a change either.
    doc.set(['relay', 'upstreamPort'], 25);
    expect(doc.toString()).toBe(YAML_FIXTURE);
  });

  it('changes only the edited field and keeps comments, order and quoting', () => {
    const doc = new YamlDocumentAdapter(YAML_FIXTURE);
    doc.set(['relay', 'upstreamHost'], 'mx2.acme.example');
    const out = doc.toString();
    expect(changedLines(YAML_FIXTURE, out)).toEqual([
      ['  upstreamHost: mx.acme.example   # Exchange Online', '  upstreamHost: mx2.acme.example # Exchange Online'],
    ]);
    expect(out).toContain("# Acme's policy — owned by the mail team");
    expect(out).toContain('# Malware is always rejected');
    expect(out).toContain("rejectMessage: 'Malware detected'");
  });

  it('keeps flow sequences in flow style when replaced', () => {
    const doc = new YamlDocumentAdapter(YAML_FIXTURE);
    doc.set(['domains', 'inbound'], ['acme.example', 'acme.test', 'acme.org']);
    expect(changedLines(YAML_FIXTURE, doc.toString())).toEqual([
      ['  inbound: [acme.example, acme.test]', '  inbound: [acme.example, acme.test, acme.org]'],
    ]);
  });

  it('adds a new block at the end without touching the rest', () => {
    const doc = new YamlDocumentAdapter(YAML_FIXTURE);
    doc.set(['limits', 'maxMessageBytes'], 5_000_000);
    const out = doc.toString();
    expect(out.startsWith(YAML_FIXTURE)).toBe(true);
    expect(out.slice(YAML_FIXTURE.length)).toBe('limits:\n  maxMessageBytes: 5000000\n');
  });

  it('deletes an optional block cleanly, and a block left empty', () => {
    const doc = new YamlDocumentAdapter(YAML_FIXTURE);
    doc.delete(['webhook']);
    let out = doc.toString();
    expect(out).not.toContain('webhook');
    expect(out).not.toContain('s3cret');
    expect(out).toContain('domains:\n  inbound: [acme.example, acme.test]');
    expect(doc.toJS().webhook).toBeUndefined();

    doc.setOrDelete(['domains', 'inbound'], []);
    out = doc.toString();
    expect(out).not.toContain('domains');
    expect(out).toContain('# Exchange Online');
  });

  it('reads values and whole blocks', () => {
    const doc = new YamlDocumentAdapter(YAML_FIXTURE);
    expect(doc.get(['relay', 'upstreamPort'])).toBe(25);
    expect(doc.get(['scanning', 'presidio', 'entities'])).toEqual(['CREDIT_CARD', 'US_SSN']);
    expect(doc.get(['rules', 1, 'action'])).toBe('QUARANTINE');
    expect(doc.get(['nope', 'x'])).toBeUndefined();
  });

  it('keeps unindented sequences unindented', () => {
    const text = 'customerId: a1\nrules:\n- name: r\n  action: ALLOW\nrelay:\n  upstreamHost: h\n';
    const doc = new YamlDocumentAdapter(text);
    doc.set(['relay', 'upstreamHost'], 'h2');
    expect(doc.toString()).toBe(text.replace('upstreamHost: h', 'upstreamHost: h2'));
  });

  it('reports where it does not parse', () => {
    try {
      new YamlDocumentAdapter('customerId: a\nrules:\n  - name: [unclosed\n');
      expect.unreachable();
    } catch (e) {
      expect(e).toBeInstanceOf(ParseError);
      expect((e as ParseError).line).toBeGreaterThan(0);
    }
    expect(() => new YamlDocumentAdapter('- just\n- a list\n')).toThrow(ParseError);
  });
});

describe('JsonDocumentAdapter', () => {
  it('saves an unchanged document byte-for-byte', () => {
    const doc = new JsonDocumentAdapter(JSON_FIXTURE);
    doc.set(['customerId'], 'acme_corp');
    expect(doc.toString()).toBe(JSON_FIXTURE);
  });

  it('changes only the edited field and keeps key order', () => {
    const doc = new JsonDocumentAdapter(JSON_FIXTURE);
    doc.set(['relay', 'upstreamHost'], 'mx2.acme.example');
    expect(changedLines(JSON_FIXTURE, doc.toString())).toEqual([
      ['    "upstreamHost": "mx.acme.example"', '    "upstreamHost": "mx2.acme.example"'],
    ]);
    expect(Object.keys(JSON.parse(doc.toString()))).toEqual(['relay', 'customerId', 'rules', 'webhook', 'limits']);
  });

  it('edits every part of the policy, including nested and new blocks', () => {
    const doc = new JsonDocumentAdapter(JSON_FIXTURE);
    doc.set(['rules', 0, 'rejectCode'], 554);
    doc.set(['domains', 'inbound'], ['acme.example']);
    doc.set(['scanning', 'presidio', 'entities'], ['IBAN_CODE']);
    const data = JSON.parse(doc.toString());
    expect(data.rules[0]).toEqual({ name: 'block-malware', condition: 'MALWARE_FOUND', action: 'REJECT', rejectCode: 554 });
    expect(data.domains).toEqual({ inbound: ['acme.example'] });
    expect(data.scanning.presidio.entities).toEqual(['IBAN_CODE']);
    expect(Object.keys(data).slice(-2)).toEqual(['domains', 'scanning']);
  });

  it('deletes an optional block cleanly, and a block left empty', () => {
    const doc = new JsonDocumentAdapter(JSON_FIXTURE);
    doc.delete(['webhook']);
    doc.setOrDelete(['limits', 'maxMessageBytes'], undefined);
    const out = doc.toString();
    expect(JSON.parse(out)).toEqual({
      relay: { upstreamPort: 25, upstreamHost: 'mx.acme.example' },
      customerId: 'acme_corp',
      rules: [{ name: 'block-malware', condition: 'MALWARE_FOUND', action: 'REJECT' }],
    });
    expect(out.endsWith('}\n')).toBe(true);
  });

  it('keeps the indent it was written with', () => {
    const text = '{\n    "customerId": "a1",\n    "relay": {\n        "upstreamHost": "h"\n    }\n}';
    const doc = new JsonDocumentAdapter(text);
    doc.set(['relay', 'upstreamHost'], 'h2');
    expect(doc.toString()).toBe(text.replace('"h"', '"h2"'));
  });

  it('reports where it does not parse', () => {
    expect(() => new JsonDocumentAdapter('{"customerId": "a",\n "x": }')).toThrow(ParseError);
    expect(() => new JsonDocumentAdapter('[1,2]')).toThrow('JSON object');
  });
});

describe('format helpers', () => {
  it('picks the adapter by Content-Type', () => {
    expect(formatOf('application/json')).toBe('json');
    expect(formatOf('application/json;charset=UTF-8')).toBe('json');
    expect(formatOf('application/yaml')).toBe('yaml');
    expect(formatOf(null)).toBe('yaml');
    expect(openDocument('{}', 'json')).toBeInstanceOf(JsonDocumentAdapter);
  });

  it('converts explicitly, and knows when comments would be lost', () => {
    expect(hasYamlComments(YAML_FIXTURE)).toBe(true);
    expect(hasYamlComments('customerId: a\nrelay:\n  upstreamHost: h\n')).toBe(false);
    const json = convert(new YamlDocumentAdapter(YAML_FIXTURE), 'json');
    expect(JSON.parse(json).relay).toEqual({ upstreamHost: 'mx.acme.example', upstreamPort: 25 });
    const yaml = convert(new JsonDocumentAdapter(JSON_FIXTURE), 'yaml');
    expect(new YamlDocumentAdapter(yaml).toJS()).toEqual(JSON.parse(JSON_FIXTURE));
  });

  it('starts new policies from a commented YAML template', () => {
    const t = newPolicyTemplate('acme_corp');
    expect(t).toMatch(/^# /);
    const doc = new YamlDocumentAdapter(t);
    expect(doc.get(['customerId'])).toBe('acme_corp');
    expect(doc.get(['rules', 0, 'condition'])).toBe('MALWARE_FOUND');
  });
});
