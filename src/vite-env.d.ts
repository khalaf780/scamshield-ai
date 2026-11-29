/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** "true" enables the optional AI-assisted mode toggle in the UI. */
  readonly VITE_ENABLE_AI?: string;
  /** AI endpoint; defaults to the same-origin "/api/analyze". */
  readonly VITE_AI_ENDPOINT?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
