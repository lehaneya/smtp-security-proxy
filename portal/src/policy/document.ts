import { diffArrays } from 'diff';
import { Document, isCollection, isMap, isScalar, isSeq, parseDocument, type ToStringOptions } from 'yaml';

export type PolicyFormat = 'yaml' | 'json';
export type Path = readonly (string | number)[];

/**
 * The policy form reads and writes through one of these, chosen by the stored policy's
 * Content-Type, so the format, comments and key order the customer wrote survive a form edit.
 * Nothing is re-serialised until a field changes: an unchanged document saves byte-for-byte.
 */
export interface PolicyDocument {
  readonly format: PolicyFormat;
  readonly contentType: string;
  get(path: Path): unknown;
  /** Sets a value, creating parent maps as needed. */
  set(path: Path, value: unknown): void;
  /** Removes a value; parents left empty by it are removed too. */
  delete(path: Path): void;
  /** `set`, or `delete` for undefined, '' and [] — what a cleared form field means. */
  setOrDelete(path: Path, value: unknown): void;
  /** The whole document as plain data (for validation and the form's initial state). */
  toJS(): Record<string, unknown>;
  toString(): string;
  readonly dirty: boolean;
}

export const YAML_TYPE = 'application/yaml';
export const JSON_TYPE = 'application/json';

export function formatOf(contentType: string | null | undefined): PolicyFormat {
  return (contentType ?? '').toLowerCase().includes('json') ? 'json' : 'yaml';
}

export function contentTypeOf(format: PolicyFormat): string {
  return format === 'json' ? JSON_TYPE : YAML_TYPE;
}

/** Parses `text` in `format`. Throws a ParseError with a line/column when it doesn't parse. */
export function openDocument(text: string, format: PolicyFormat): PolicyDocument {
  return format === 'json' ? new JsonDocumentAdapter(text) : new YamlDocumentAdapter(text);
}

export class ParseError extends Error {
  constructor(message: string, readonly line?: number, readonly column?: number) {
    super(message);
  }
}

const isEmpty = (v: unknown) =>
  v === undefined || v === null || v === '' || (Array.isArray(v) && v.length === 0);

// ---------------------------------------------------------------------------------------------

export class YamlDocumentAdapter implements PolicyDocument {
  readonly format = 'yaml' as const;
  readonly contentType = YAML_TYPE;
  private readonly doc: Document.Parsed;
  private readonly original: string;
  private readonly options: ToStringOptions;
  dirty = false;

  constructor(text: string) {
    this.original = text;
    this.doc = parseDocument(text, { keepSourceTokens: false, prettyErrors: true });
    if (this.doc.errors.length > 0) {
      const e = this.doc.errors[0];
      throw new ParseError(e.message.split('\n')[0], e.linePos?.[0].line, e.linePos?.[0].col);
    }
    if (this.doc.contents !== null && !isMap(this.doc.contents)) {
      throw new ParseError('A policy must be a YAML mapping (key: value pairs)');
    }
    this.options = {
      lineWidth: 0, // never fold long strings the customer wrote on one line
      // Keep "key:\n- item" if that's how the sequences were written.
      indentSeq: !/^[ \t]*[\w"']+:[ \t]*(#.*)?\r?\n-[ \t]/m.test(text),
      flowCollectionPadding: /[[{] \S/.test(text),
    };
  }

  get(path: Path): unknown {
    const v = this.doc.getIn(path, false);
    return isCollection(v) ? v.toJSON() : v;
  }

  set(path: Path, value: unknown): void {
    if (Object.is(this.get(path), value)) return;
    const existing = this.doc.getIn(path, true);
    if (isScalar(existing) && (value === null || typeof value !== 'object')) {
      // Keeps the scalar's quoting style and its comments.
      existing.value = value;
    } else {
      const node = this.doc.createNode(value);
      if (isSeq(existing) && isSeq(node)) {
        node.flow = existing.flow; // [a, b] stays [a, b]
        node.comment = existing.comment;
        node.commentBefore = existing.commentBefore;
      }
      if (this.doc.contents === null) this.doc.contents = this.doc.createNode({}) as never;
      this.doc.setIn(path, node);
    }
    this.dirty = true;
  }

  delete(path: Path): void {
    if (!this.doc.hasIn(path)) return;
    this.doc.deleteIn(path);
    this.dirty = true;
    for (let n = path.length - 1; n > 0; n--) {
      const parent = this.doc.getIn(path.slice(0, n), true);
      if (isMap(parent) && parent.items.length === 0) this.doc.deleteIn(path.slice(0, n));
      else break;
    }
  }

  setOrDelete(path: Path, value: unknown): void {
    if (isEmpty(value)) this.delete(path);
    else this.set(path, value);
  }

  toJS(): Record<string, unknown> {
    return (this.doc.toJS() ?? {}) as Record<string, unknown>;
  }

  toString(): string {
    if (!this.dirty) return this.original;
    return keepUntouchedLines(this.original, this.doc.toString(this.options), this.options);
  }
}

/**
 * The yaml library re-prints the whole document, which normalises lines nobody edited (comment
 * alignment, spacing). Print the original the same way, diff that against the edited print, and
 * take every line the edit didn't touch from the original text, so only edited lines change.
 * Falls back to the plain print when the original's print doesn't line up with its source.
 */
function keepUntouchedLines(original: string, edited: string, options: ToStringOptions): string {
  const source = original.split('\n');
  const printed = parseDocument(original).toString(options).split('\n');
  if (source[source.length - 1] === '' && printed[printed.length - 1] !== '') printed.push('');
  if (printed.length !== source.length) return edited;
  const out: string[] = [];
  let i = 0;
  for (const part of diffArrays(printed, edited.split('\n'))) {
    if (part.added) out.push(...part.value);
    else if (part.removed) i += part.value.length;
    else for (let k = 0; k < part.value.length; k++) out.push(source[i++]);
  }
  return out.join('\n');
}

// ---------------------------------------------------------------------------------------------

export class JsonDocumentAdapter implements PolicyDocument {
  readonly format = 'json' as const;
  readonly contentType = JSON_TYPE;
  private readonly data: Record<string, unknown>;
  private readonly original: string;
  private readonly indent: string | number;
  dirty = false;

  constructor(text: string) {
    this.original = text;
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch (e) {
      throw jsonParseError(e as Error, text);
    }
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new ParseError('A policy must be a JSON object');
    }
    this.data = parsed as Record<string, unknown>;
    const m = /^\{\r?\n([ \t]+)"/.exec(text);
    this.indent = m ? m[1] : 2;
  }

  get(path: Path): unknown {
    let cur: unknown = this.data;
    for (const k of path) {
      if (cur === null || typeof cur !== 'object') return undefined;
      cur = (cur as Record<string | number, unknown>)[k];
    }
    return cur;
  }

  set(path: Path, value: unknown): void {
    if (path.length === 0) throw new Error('empty path');
    if (Object.is(this.get(path), value)) return;
    let cur = this.data as Record<string | number, unknown>;
    for (let i = 0; i < path.length - 1; i++) {
      const k = path[i];
      const next = cur[k];
      if (next === null || typeof next !== 'object') {
        cur[k] = typeof path[i + 1] === 'number' ? [] : {};
      }
      cur = cur[k] as Record<string | number, unknown>;
    }
    // Assigning to an existing key keeps its position; a new key goes last.
    cur[path[path.length - 1]] = value;
    this.dirty = true;
  }

  delete(path: Path): void {
    if (this.get(path) === undefined) return;
    const parentPath = path.slice(0, -1);
    const parent = this.get(parentPath) as Record<string | number, unknown> | unknown[];
    const last = path[path.length - 1];
    if (Array.isArray(parent) && typeof last === 'number') parent.splice(last, 1);
    else delete (parent as Record<string | number, unknown>)[last];
    this.dirty = true;
    for (let n = parentPath.length; n > 0; n--) {
      const p = this.get(path.slice(0, n));
      if (p && typeof p === 'object' && !Array.isArray(p) && Object.keys(p).length === 0) {
        this.delete(path.slice(0, n));
      } else break;
    }
  }

  setOrDelete(path: Path, value: unknown): void {
    if (isEmpty(value)) this.delete(path);
    else this.set(path, value);
  }

  toJS(): Record<string, unknown> {
    return structuredClone(this.data);
  }

  toString(): string {
    if (!this.dirty) return this.original;
    const eol = this.original.endsWith('\n') ? '\n' : '';
    return JSON.stringify(this.data, null, this.indent) + eol;
  }
}

function jsonParseError(e: Error, text: string): ParseError {
  // V8: "... at position 123" or "(line 4 column 7)"
  const lc = /line (\d+) column (\d+)/.exec(e.message);
  if (lc) return new ParseError(e.message, Number(lc[1]), Number(lc[2]));
  const pos = /position (\d+)/.exec(e.message);
  if (pos) {
    const before = text.slice(0, Number(pos[1]));
    const line = before.split('\n').length;
    return new ParseError(e.message, line, Number(pos[1]) - before.lastIndexOf('\n'));
  }
  return new ParseError(e.message);
}

// ---------------------------------------------------------------------------------------------

/**
 * Explicit "Convert to YAML/JSON". YAML comments can't survive the trip to JSON; the UI warns
 * before calling this.
 */
export function convert(doc: PolicyDocument, to: PolicyFormat): string {
  const data = doc.toJS();
  if (to === 'json') return JSON.stringify(data, null, 2) + '\n';
  return new Document(data).toString({ lineWidth: 0 });
}

/** True when the YAML text has comments that a conversion to JSON would drop. */
export function hasYamlComments(text: string): boolean {
  const doc = parseDocument(text);
  let found = !!doc.commentBefore || !!doc.comment;
  const visit = (node: unknown) => {
    if (found || !node || typeof node !== 'object') return;
    const n = node as { commentBefore?: string; comment?: string; items?: unknown[]; key?: unknown; value?: unknown };
    if (n.commentBefore || n.comment) { found = true; return; }
    if (Array.isArray(n.items)) n.items.forEach(visit);
    if ('key' in n) visit(n.key);
    if ('value' in n) visit(n.value);
  };
  visit(doc.contents);
  return found;
}

/** New policies start from this, with the customer id filled in. */
export function newPolicyTemplate(customerId: string): string {
  return `# Policy for ${customerId}. Rules are checked in order; the first match wins.
# Field reference: the "Raw" tab offers completion from the published schema.
customerId: ${customerId}

scanning:
  clamav:
    enabled: true          # malware scanning
    timeout: PT10S
  presidio:
    enabled: true          # personal data (PII) detection
    entities: [CREDIT_CARD, US_SSN]
    confidenceThreshold: 0.6
    timeout: PT10S
  tika:
    enabled: true          # attachment type checks
    blockedMimeTypes: []

rules:
  - name: block-malware
    condition: MALWARE_FOUND
    action: REJECT
    rejectCode: 550
    rejectMessage: "Malware detected"
  - name: quarantine-pii
    condition: PII_DETECTED
    entities: [CREDIT_CARD, US_SSN]
    action: QUARANTINE

# Where clean mail is delivered (your mail server).
relay:
  upstreamHost: mail.example.com
  upstreamPort: 25
  useTls: true

quarantine:
  retentionDays: 30
`;
}
