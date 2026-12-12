#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { checkSetup, parseEnvText } from '../src/setup-check.js';

function usage() {
  return [
    'Usage: tracabot-setup --check [env-file]',
    '',
    'Validates local TRACaBot configuration without starting the bot, contacting Telegram,',
    'or writing to the DKG graph. It never prints token or key values.'
  ].join('\n');
}

const args = process.argv.slice(2);
if (args.includes('--help') || args.includes('-h')) {
  console.log(usage());
  process.exit(0);
}
const checkIndex = args.indexOf('--check');
const envArg = checkIndex >= 0 ? args[checkIndex + 1] : args[0];
if (checkIndex < 0) {
  console.error(usage());
  process.exit(2);
}
const envPath = resolve(envArg || '.env');
let text = '';
try {
  text = readFileSync(envPath, 'utf8');
} catch {
  console.error(`Cannot read ${envPath}. Copy .env.example to .env and fill it in first.`);
  process.exit(1);
}
const result = checkSetup(parseEnvText(text), { envPath });
console.log(JSON.stringify({ ok: result.ok, errors: result.errors, warnings: result.warnings, redacted: result.redacted }, null, 2));
process.exit(result.ok ? 0 : 1);
