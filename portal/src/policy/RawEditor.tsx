import Editor, { type OnMount } from '@monaco-editor/react';
import { Spinner } from '@fluentui/react-components';
import { useEffect, useRef, useState } from 'react';
import type { PolicyError } from '../api/problem';
import type { PolicyFormat } from './document';
import { setupMonaco } from './monacoSetup';

export interface RawEditorProps {
  value: string;
  format: PolicyFormat;
  onChange: (text: string) => void;
  /** The published JSON Schema, for completion and inline errors. */
  schema: object | null;
  /** Errors the API reported, shown as markers next to the schema's own. */
  serverErrors: PolicyError[];
  dark: boolean;
  readOnly?: boolean;
}

/** The raw tab: Monaco in YAML or JSON mode. Loaded lazily; it is most of the bundle. */
export default function RawEditor({ value, format, onChange, schema, serverErrors, dark, readOnly }: RawEditorProps) {
  const [ready, setReady] = useState(false);
  const mounted = useRef<Parameters<OnMount>[1] | null>(null);
  const editorRef = useRef<Parameters<OnMount>[0] | null>(null);

  useEffect(() => {
    let live = true;
    void setupMonaco(schema).then(() => live && setReady(true));
    return () => { live = false; };
  }, [schema]);

  useEffect(() => {
    const monaco = mounted.current;
    const model = editorRef.current?.getModel();
    if (!monaco || !model) return;
    monaco.editor.setModelMarkers(model, 'policy-api', serverErrors.map((e) => {
      const line = e.line ?? 1;
      const col = e.column ?? 1;
      return {
        severity: monaco.MarkerSeverity.Error,
        message: e.pointer ? `${e.pointer}: ${e.message}` : e.message,
        startLineNumber: line,
        startColumn: col,
        endLineNumber: line,
        endColumn: e.line ? model.getLineMaxColumn(line) : col + 1,
      };
    }));
  }, [serverErrors, ready]);

  if (!ready) return <Spinner label="Loading editor…" />;
  return (
    <Editor
      height="60vh"
      // The file name is what the schema's fileMatch keys on.
      path={format === 'json' ? 'policy.json' : 'policy.yaml'}
      language={format}
      value={value}
      theme={dark ? 'vs-dark' : 'vs'}
      onChange={(v) => onChange(v ?? '')}
      onMount={(editor, monaco) => {
        editorRef.current = editor;
        mounted.current = monaco;
      }}
      options={{
        readOnly,
        minimap: { enabled: false },
        tabSize: 2,
        insertSpaces: true,
        scrollBeyondLastLine: false,
        wordWrap: 'on',
        quickSuggestions: { other: true, strings: true, comments: false },
        ariaLabel: `Policy (${format.toUpperCase()})`,
      }}
    />
  );
}
