/// <reference types="vite/client" />

declare module '*.vue' {
  import type { DefineComponent } from 'vue';
  const component: DefineComponent<object, object, unknown>;
  export default component;
}

interface ImportMetaEnv {
  /** Default server for new installs, e.g. https://api.secapper.app */
  readonly VITE_SECAPPER_API_URL?: string;
  /** Firebase Web API key; without it the server's development sign-in is used. */
  readonly VITE_FIREBASE_API_KEY?: string;
}
