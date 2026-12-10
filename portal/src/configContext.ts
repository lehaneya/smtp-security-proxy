import { createContext, useContext } from 'react';
import type { PortalConfig } from './config';

export const ConfigContext = createContext<PortalConfig | null>(null);

export function usePortalConfig(): PortalConfig {
  const c = useContext(ConfigContext);
  if (!c) throw new Error('config not loaded');
  return c;
}
