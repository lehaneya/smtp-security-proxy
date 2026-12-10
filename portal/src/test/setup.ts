import '@testing-library/jest-dom/vitest';
import { cleanup, configure } from '@testing-library/react';
import { afterEach } from 'vitest';
import { setApiBaseUrl } from '../api/client';

// Relative URLs need a base under jsdom.
setApiBaseUrl('http://portal.test');

afterEach(() => cleanup());

// findBy*/waitFor give up after 1s by default; a save round trip plus a Fluent
// dialog render can take longer than that on a shared CI runner.
configure({ asyncUtilTimeout: 5000 });

// jsdom lacks these; Fluent and the theme hook use them.
if (!window.matchMedia) {
  window.matchMedia = ((q: string) => ({
    matches: false, media: q, onchange: null,
    addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {}, dispatchEvent: () => false,
  })) as unknown as typeof window.matchMedia;
}
if (!window.ResizeObserver) {
  window.ResizeObserver = class { observe() {} unobserve() {} disconnect() {} } as unknown as typeof ResizeObserver;
}
