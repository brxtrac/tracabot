#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { readdirSync, statSync } from 'node:fs';
import { join, extname } from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));

function collectJsFiles(directory, collected) {
  let entries;
  try {
    entries = readdirSync(directory);
  } catch {
    return;
  }

  for (const entry of entries) {
    const absolutePath = join(directory, entry);
    let stats;
    try {
      stats = statSync(absolutePath);
    } catch {
      continue;
    }

    if (stats.isDirectory()) {
      collectJsFiles(absolutePath, collected);
    } else if (stats.isFile() && extname(absolutePath) === '.js') {
      collected.push(absolutePath);
    }
  }
}

const files = [];
for (const directory of ['src', 'bin', 'scripts']) {
  collectJsFiles(join(repoRoot, directory), files);
}
files.sort();

for (const filePath of files) {
  const result = spawnSync(process.execPath, ['--check', filePath], { encoding: 'utf8' });

  if (result.error || result.status !== 0) {
    process.stderr.write(`${filePath}\n`);
    if (result.stderr) process.stderr.write(result.stderr);
    if (result.error) process.stderr.write(`${String(result.error)}\n`);
    process.exit(1);
  }
}

console.log(`Syntax check passed for ${files.length} JS files.`);
process.exit(0);
