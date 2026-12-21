// Entry point: reads the configuration, connects to MongoDB and starts listening.
import { createApp } from './app.js';
import { createDevVerifier, createFirebaseVerifier } from './auth.js';
import { loadConfig } from './config.js';
import { connectDatabase } from './db.js';
import { createRealtimeHub } from './realtime.js';
import { startTrashSweeper } from './retention.js';
import { createAzureStorage, createLocalStorage } from './storage.js';

const config = loadConfig();
const db = await connectDatabase(config.MONGODB_URI, config.MONGODB_DB);
const verifier =
  config.AUTH_MODE === 'firebase' ? await createFirebaseVerifier(config) : createDevVerifier(config.DEV_AUTH_SECRET!);
const storage = config.STORAGE_MODE === 'azure' ? await createAzureStorage(config) : createLocalStorage(config);

if (config.AUTH_MODE === 'dev') console.warn('AUTH_MODE=dev: test sign-in tokens are accepted. Never use this in production.');

const hub = createRealtimeHub({ db, verifier });
const server = createApp({ config, db, verifier, storage, notify: hub.notify }).listen(config.PORT, () => {
  console.log(`Secapper API listening on port ${config.PORT} (${config.NODE_ENV})`);
});
hub.attach(server);
const stopSweeper = startTrashSweeper(db, storage, (uid, latestSeq) => hub.notify(uid, { type: 'changes', latestSeq }));

const shutdown = (signal: string) => {
  console.log(`${signal} received, shutting down`);
  stopSweeper();
  hub.close();
  server.close(() => void db.close().then(() => process.exit(0)));
  setTimeout(() => process.exit(1), 10_000).unref();
};
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
