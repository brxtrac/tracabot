#!/usr/bin/env node
import { loadConfig } from '../src/config.js';
import { DkgClient } from '../src/dkg-client.js';
import { EventStore } from '../src/store.js';
import { pollArtifacts } from '../src/telegram-artifacts.js';

const config = loadConfig();
const store = new EventStore(config.databasePath, { legacyPath: config.legacyStorePath });
const controller = new AbortController();
process.once('SIGTERM', () => controller.abort());
process.once('SIGINT', () => controller.abort());
pollArtifacts({ config, store, dkg: new DkgClient(config), signal: controller.signal, once: process.argv.includes('--once') })
  .catch((error) => {
    if (!controller.signal.aborted) {
      const message = (error instanceof Error ? error.message : String(error)).replace(/bot\d+:[A-Za-z0-9_-]+/g, 'bot<redacted>');
      console.error(message);
      process.exitCode = 1;
    }
  })
  .finally(() => {
    store?.close?.();
  });
