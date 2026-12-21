// All environment settings are read here and nowhere else. See .env.example.
import { z } from 'zod';

const bool = z
  .enum(['true', 'false'])
  .default('false')
  .transform((v) => v === 'true');

const schema = z
  .object({
    NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
    PORT: z.coerce.number().int().positive().default(8080),
    /** Base URL clients use to reach this server; used in local storage links. */
    PUBLIC_URL: z.string().url().default('http://localhost:8080'),

    MONGODB_URI: z.string().min(1).default('mongodb://localhost:27017'),
    MONGODB_DB: z.string().min(1).default('secapper'),

    /** firebase = real Firebase ID tokens; dev = locally signed test tokens (never in production). */
    AUTH_MODE: z.enum(['firebase', 'dev']).default('firebase'),
    FIREBASE_PROJECT_ID: z.string().optional(),
    /** Service account JSON (one line). Optional on Azure if using application default credentials. */
    FIREBASE_SERVICE_ACCOUNT_JSON: z.string().optional(),
    DEV_AUTH_SECRET: z.string().min(32).optional(),

    /** azure = Azure Blob Storage with SAS links; local = files on disk served by this server (development only). */
    STORAGE_MODE: z.enum(['azure', 'local']).default('azure'),
    AZURE_STORAGE_ACCOUNT: z.string().optional(),
    AZURE_STORAGE_KEY: z.string().optional(),
    AZURE_STORAGE_CONTAINER: z.string().default('vault'),
    LOCAL_STORAGE_DIR: z.string().default('./.data/blobs'),
    LOCAL_STORAGE_SECRET: z.string().min(32).optional(),

    DEFAULT_QUOTA_BYTES: z.coerce.number().int().positive().default(1024 * 1024 * 1024),
    RATE_LIMIT_PER_MINUTE: z.coerce.number().int().positive().default(60),
    /** Key, unlock and sign-in endpoints get a smaller budget (NFR-SEC-04). */
    AUTH_RATE_LIMIT_PER_MINUTE: z.coerce.number().int().positive().default(10),
    /** Requests that fail sign-in, per IP address and minute, before the address is refused. */
    FAILED_AUTH_PER_MINUTE: z.coerce.number().int().positive().default(30),
    CORS_ORIGINS: z.string().default(''),
    TRUST_PROXY: bool,

    /** AI service (ai/, Python). Without it, unusual activity is scored by the built-in rules. */
    AI_SERVICE_URL: z.string().url().optional(),
    AI_SERVICE_TOKEN: z.string().min(16).optional(),
    /** Request header with the caller's country code, set by a trusted proxy (for example cf-ipcountry). */
    COUNTRY_HEADER: z.string().optional(),
    /** Newest app version; older devices get an "update the app" recommendation. */
    LATEST_APP_VERSION: z.string().optional(),
    /** Delay before activity is scored, so a burst is scored once (ms). */
    ANOMALY_DEBOUNCE_MS: z.coerce.number().int().min(0).default(5000),
  })
  .superRefine((c, ctx) => {
    const need = (ok: boolean, path: string, message: string) => {
      if (!ok) ctx.addIssue({ code: z.ZodIssueCode.custom, path: [path], message });
    };
    if (c.NODE_ENV === 'production') {
      need(c.AUTH_MODE === 'firebase', 'AUTH_MODE', 'must be "firebase" in production');
      need(c.STORAGE_MODE === 'azure', 'STORAGE_MODE', 'must be "azure" in production');
    }
    if (c.AUTH_MODE === 'firebase') need(!!c.FIREBASE_PROJECT_ID, 'FIREBASE_PROJECT_ID', 'required when AUTH_MODE=firebase');
    if (c.AUTH_MODE === 'dev') need(!!c.DEV_AUTH_SECRET, 'DEV_AUTH_SECRET', 'required when AUTH_MODE=dev (32+ characters)');
    if (c.STORAGE_MODE === 'azure') {
      need(!!c.AZURE_STORAGE_ACCOUNT, 'AZURE_STORAGE_ACCOUNT', 'required when STORAGE_MODE=azure');
      need(!!c.AZURE_STORAGE_KEY, 'AZURE_STORAGE_KEY', 'required when STORAGE_MODE=azure');
    }
    if (c.NODE_ENV === 'production' && c.AI_SERVICE_URL) need(!!c.AI_SERVICE_TOKEN, 'AI_SERVICE_TOKEN', 'required with AI_SERVICE_URL in production');
    if (c.STORAGE_MODE === 'local') need(!!c.LOCAL_STORAGE_SECRET, 'LOCAL_STORAGE_SECRET', 'required when STORAGE_MODE=local (32+ characters)');
  });

export type Config = z.infer<typeof schema>;

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const parsed = schema.safeParse(env);
  if (!parsed.success) {
    const lines = parsed.error.issues.map((i) => `  ${i.path.join('.')}: ${i.message}`);
    throw new Error(`Invalid configuration:\n${lines.join('\n')}`);
  }
  return parsed.data;
}
