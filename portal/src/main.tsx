import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App, StartupError } from './App';
import { setApiBaseUrl } from './api/client';
import { loadConfig } from './config';

const root = createRoot(document.getElementById('root')!);

loadConfig()
  .then((config) => {
    setApiBaseUrl(config.apiBaseUrl);
    document.title = config.brandName;
    root.render(
      <StrictMode>
        <App config={config} />
      </StrictMode>,
    );
  })
  .catch((e: unknown) => root.render(<StartupError error={e} />));
