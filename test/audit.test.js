'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { runAudit, gradeFor, VERSION } = require('../bin/k-sef.js');

const CLI = path.join(__dirname, '..', 'bin', 'k-sef.js');

function project(files = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ksef-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  return dir;
}

function cli(args, cwd) {
  return spawnSync(process.execPath, [CLI, ...args], { cwd, encoding: 'utf8', env: { ...process.env, NO_COLOR: '1' } });
}

const GOOD = {
  '.gitleaks.toml': '',
  'next.config.js': '',
  '.github/workflows/security-gate.yml': '',
};

test('empty project loses points for gitleaks, headers and CI gate', () => {
  const r = runAudit(project());
  assert.equal(r.score, 60);
  assert.equal(r.issues.length, 3);
  assert.equal(r.passes.length, 0);
});

test('fully configured project scores 100', () => {
  const r = runAudit(project(GOOD));
  assert.equal(r.score, 100);
  assert.equal(r.grade, 'A+');
  assert.deepEqual(r.issues, []);
});

test('.env without .gitignore is CRITICAL', () => {
  const r = runAudit(project({ ...GOOD, '.env': 'SECRET=1' }));
  assert.equal(r.score, 75);
  assert.equal(r.issues[0].severity, 'CRITICAL');
});

for (const rule of ['.env', '/.env', '.env*', '.env.*']) {
  test(`.env ignored by "${rule}" passes`, () => {
    const r = runAudit(project({ ...GOOD, '.env': 'SECRET=1', '.gitignore': `node_modules\n${rule}\n` }));
    assert.equal(r.score, 100);
    assert.ok(r.passes.some(p => p.includes('.env is safely ignored')));
  });
}

test('.gitignore that only ignores .env.local does NOT protect .env', () => {
  const r = runAudit(project({ ...GOOD, '.env': 'SECRET=1', '.gitignore': '.env.local\n' }));
  assert.equal(r.issues[0].severity, 'CRITICAL');
});

test('Dockerfile running as root is flagged, USER node passes', () => {
  const root = runAudit(project({ ...GOOD, Dockerfile: 'FROM node:20\nCMD ["node","x.js"]\n' }));
  assert.equal(root.score, 90);
  assert.equal(root.issues[0].cwe, 'CWE-250');
  const safe = runAudit(project({ ...GOOD, Dockerfile: 'FROM node:20\nUSER node\n' }));
  assert.equal(safe.score, 100);
});

test('gradeFor boundaries', () => {
  assert.equal(gradeFor(100), 'A+');
  assert.equal(gradeFor(90), 'A+');
  assert.equal(gradeFor(89), 'B (Good)');
  assert.equal(gradeFor(75), 'B (Good)');
  assert.equal(gradeFor(74), 'C (Needs Remediation)');
  assert.equal(gradeFor(60), 'C (Needs Remediation)');
  assert.equal(gradeFor(59), 'F (Failing)');
});

test('--version matches package.json', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8'));
  assert.equal(VERSION, pkg.version);
  assert.equal(cli(['--version']).stdout.trim(), `v${pkg.version}`);
});

test('audit --json prints only valid JSON', () => {
  const res = cli(['audit', '--json'], project());
  assert.equal(res.status, 0);
  const parsed = JSON.parse(res.stdout);
  assert.equal(parsed.score, 60);
});

test('audit --fail-under exits 1 below the threshold and 0 at or above it', () => {
  const dir = project();
  assert.equal(cli(['audit', '--fail-under', '90'], dir).status, 1);
  assert.equal(cli(['audit', '--fail-under', '60'], dir).status, 0);
  assert.equal(cli(['audit', '--fail-under', '50'], dir).status, 0);
});

test('audit --fail-under rejects a bad value with exit 2', () => {
  assert.equal(cli(['audit', '--fail-under', 'abc'], project()).status, 2);
  assert.equal(cli(['audit', '--fail-under', '150'], project()).status, 2);
});

test('unknown command exits 1', () => {
  assert.equal(cli(['nope']).status, 1);
});

test('rules writes the file once, skips an existing one, and --force overwrites it', () => {
  const dir = project({ Dockerfile: 'FROM scratch\n# mine\n' });
  const skipped = cli(['rules', 'docker'], dir);
  assert.equal(skipped.status, 0);
  assert.match(skipped.stdout, /Skipped/);
  assert.equal(fs.readFileSync(path.join(dir, 'Dockerfile'), 'utf8'), 'FROM scratch\n# mine\n');

  const forced = cli(['rules', 'docker', '--force'], dir);
  assert.match(forced.stdout, /Created/);
  assert.notEqual(fs.readFileSync(path.join(dir, 'Dockerfile'), 'utf8'), 'FROM scratch\n# mine\n');

  const fresh = project();
  assert.equal(cli(['rules', 'supabase'], fresh).status, 0);
  assert.ok(fs.existsSync(path.join(fresh, 'supabase-rls-baseline.sql')));
});
