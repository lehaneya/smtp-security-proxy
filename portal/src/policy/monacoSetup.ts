import * as monaco from './monaco-slim.js';
import EditorWorker from 'monaco-editor/esm/vs/editor/editor.worker.js?worker';
import JsonWorker from 'monaco-editor/esm/vs/language/json/json.worker.js?worker';
import { loader } from '@monaco-editor/react';
import { configureMonacoYaml } from 'monaco-yaml';
import YamlWorker from './yaml.worker.js?worker';

/**
 * Monaco is bundled (no CDN, so the CSP stays 'self') and loaded only with the raw tab. YAML and
 * JSON both validate and complete against the published policy schema (9c).
 */
let configured: Promise<typeof monaco> | null = null;

export const SCHEMA_URI = 'https://al-security.invalid/schemas/customer-policy.json';

export function setupMonaco(schema: object | null): Promise<typeof monaco> {
  if (configured) return configured;
  (globalThis as unknown as { MonacoEnvironment: monaco.Environment }).MonacoEnvironment = {
    getWorker(_id: string, label: string) {
      if (label === 'yaml') return new YamlWorker();
      if (label === 'json') return new JsonWorker();
      return new EditorWorker();
    },
  };
  if (schema) {
    configureMonacoYaml(monaco, {
      enableSchemaRequest: false,
      validate: true,
      completion: true,
      hover: true,
      schemas: [{ uri: SCHEMA_URI, fileMatch: ['**/policy.yaml'], schema: schema as never }],
    });
    monaco.json.jsonDefaults.setDiagnosticsOptions({
      validate: true,
      allowComments: false,
      enableSchemaRequest: false,
      schemas: [{ uri: SCHEMA_URI, fileMatch: ['**/policy.json'], schema }],
    });
  }
  loader.config({ monaco });
  configured = loader.init();
  return configured;
}
