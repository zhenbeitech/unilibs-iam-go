#!/usr/bin/env node
// unilibs-iam-go build gate: GOWORK=off build + full test run, proving the repo
// builds from a clean module checkout by version.
// Iron law: dependency direction is this repo → unilibs-go/iam (api/local/contract),
// never the reverse; the main repo has zero awareness of this repo.
// Zero TS dependencies; runs natively on node >= 22.18 (type stripping, no build,
// no artifacts).
//
// Usage: node scripts/gate.ts

import { spawnSync } from 'node:child_process';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const env = { ...process.env, GOWORK: 'off' };

let rc = spawnSync('go', ['build', './...'], { cwd: repo, env, stdio: 'inherit' }).status ?? 1;
if (rc === 0) {
  rc = spawnSync('go', ['test', './...'], { cwd: repo, env, stdio: 'inherit' }).status ?? 1;
}
if (rc !== 0) process.exit(rc);
console.log('GATE_PASSED');
