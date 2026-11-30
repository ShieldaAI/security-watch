import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync, spawn } from 'node:child_process';
import {
  mkdtempSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
  existsSync,
  rmSync,
  statSync,
  chmodSync,
  symlinkSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { DatabaseSync } from 'node:sqlite';
import { acquireLock } from '../dist/lock.js';
import { Store } from '../dist/store.js';
import { parse } from 'yaml';

const cli = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
// Fail closed if an offline fixture accidentally attempts any network request.
const noNetwork =
  'data:text/javascript,' +
  encodeURIComponent(
    "import http from 'node:http'; import https from 'node:https'; import {syncBuiltinESMExports} from 'node:module'; const fail=()=>{throw new Error('TEST_NETWORK_FORBIDDEN')}; http.request=fail; https.request=fail; globalThis.fetch=fail; syncBuiltinESMExports();",
  );
function run(args, cwd, extraEnv = {}) {
  const result = spawnSync(process.execPath, ['--import', noNetwork, cli, ...args], {
    cwd,
    env: { ...process.env, ...extraEnv },
    encoding: 'utf8',
    timeout: 8000,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  if (result.error) throw result.error;
  return { code: result.status, stdout: result.stdout, stderr: result.stderr };
}
function fixture(t, overrides = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'watch-cli-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const now = new Date().toISOString();
  const config = {
    version: 1,
    inventory: './systems.json',
    database: './state/watch.db',
    sources: { cve_now: false, hacker_news: false, osv: false, github: false, kev: false, feeds: [] },
    models: { enabled: false },
    policy: { library: { levels: ['critical'], channels: ['slack'] }, health_channels: [] },
    notifications: { slack: { webhook_url_env: 'WATCH_CLI_SLACK_TOKEN' } },
    ...overrides,
  };
  writeFileSync(join(dir, 'security-watch.yaml'), JSON.stringify(config));
  writeFileSync(
    join(dir, 'systems.json'),
    JSON.stringify({
      systems: [
        {
          id: 'prod',
          name: 'Production',
          environment: 'production',
          exposure: 'internet',
          criticality: 'high',
          updated_at: now,
          components: [{ id: 'parser', ecosystem: 'npm', name: 'test-parser', version: '1.0.0' }],
          products: [],
          keywords: [],
        },
      ],
    }),
  );
  const evidence = [
    {
      id: 'GHSA-test-test-test',
      source: 'github',
      kind: 'advisory',
      title: 'Test parser critical issue',
      url: 'https://example.com/advisory',
      description: 'Offline fixture only.',
      aliases: ['CVE-2026-12345'],
      severity: 'critical',
      modified_at: now,
      fetched_at: now,
      packages: [{ ecosystem: 'npm', name: 'test-parser', range: '<2.0.0', fixed: '2.0.0' }],
    },
  ];
  const evidencePath = join(dir, 'evidence.json');
  writeFileSync(evidencePath, JSON.stringify(evidence));
  return {
    dir,
    configPath: join(dir, 'security-watch.yaml'),
    db: join(dir, 'state/watch.db'),
    evidencePath,
    config,
  };
}
function scan(f, extra = []) {
  return run(['scan', '--fixture', f.evidencePath, ...extra], f.dir);
}
async function waitFor(fn, milliseconds = 6000) {
  const end = Date.now() + milliseconds;
  while (Date.now() < end) {
    if (fn()) return;
    await delay(25);
  }
  assert.fail('Timed out waiting for child process');
}
function worker(t, f, env = {}) {
  const child = spawn(process.execPath, ['--import', noNetwork, cli, 'start', '--config', f.configPath], {
    cwd: f.dir,
    env: { ...process.env, ...env },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const logs = { stdout: '', stderr: '' };
  child.stdout.on('data', (chunk) => {
    logs.stdout += chunk;
  });
  child.stderr.on('data', (chunk) => {
    logs.stderr += chunk;
  });
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) {
      child.kill('SIGTERM');
      await delay(1100);
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
    }
  });
  return { child, logs };
}

test('providers lists supported protocols without configuration, credentials or network access', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'watch-providers-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const result = run(['providers'], dir);
  assert.equal(result.code, 0, result.stderr);
  const providers = JSON.parse(result.stdout);
  for (const id of ['openai', 'anthropic', 'gemini', 'cohere', 'azure-openai', 'openai-compatible', 'ollama'])
    assert(
      providers.some((provider) => provider.id === id),
      id,
    );
  assert(!existsSync(join(dir, 'data')));
  assert.equal(run(['providers', '--notify'], dir).code, 1);
});

test('init --yes creates private config without overwriting existing user files', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'watch-init-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const first = run(['init', '--yes'], dir);
  assert.equal(first.code, 0, first.stderr);
  const path = join(dir, 'security-watch.yaml');
  const initial = readFileSync(path, 'utf8');
  assert.equal(statSync(path).mode & 0o777, 0o600);
  assert(existsSync(join(dir, 'systems.yaml')));
  const second = run(['init', '--yes'], dir);
  assert.equal(second.code, 1);
  assert.match(second.stderr, /never overwrites/);
  assert.equal(readFileSync(path, 'utf8'), initial);
  assert(!existsSync(join(dir, 'data/watch.db')));
});

test('init creates a usable platform inventory, provider config and independent scan timing', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'watch-setup-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const result = run(
    [
      'init',
      '--yes',
      '--systems',
      'nodejs,python,nodejs',
      '--provider',
      'openai',
      '--model',
      'test-model',
      '--poll-minutes',
      '30',
      '--lookback-minutes',
      '40',
    ],
    dir,
  );
  assert.equal(result.code, 0, result.stderr);
  const config = parse(readFileSync(join(dir, 'security-watch.yaml'), 'utf8'));
  const inventory = parse(readFileSync(join(dir, 'systems.yaml'), 'utf8'));
  assert.deepEqual(
    inventory.systems.map((s) => s.id),
    ['nodejs', 'python'],
  );
  assert(inventory.systems.every((s) => s.products.every((p) => p.version === undefined)));
  assert.equal(config.poll_interval_minutes, 30);
  assert.equal(config.news_lookback_minutes, 40);
  assert.equal(config.models.analysis.provider, 'openai');
  assert.equal(config.models.analysis.api_key_env, 'OPENAI_API_KEY');
  // Alerts go to the console until Slack or email is set up.
  assert.deepEqual(config.policy.news.channels, ['console']);
  assert.deepEqual(config.notifications.console, {});
  // Templates describe products: nothing for OSV, but KEV and EPSS apply to products too.
  assert.notEqual(config.sources.osv, true);
  assert.equal(config.sources.kev, true);
  assert.equal(config.sources.epss, true);
  assert.match(readFileSync(join(dir, '.env.example'), 'utf8'), /OPENAI_API_KEY=/);
  assert.equal(statSync(join(dir, '.env.example')).mode & 0o777, 0o600);
  assert.match(result.stdout, /--credentials-file/);
  const templates = JSON.parse(run(['templates'], dir).stdout);
  assert.equal(templates.length, 24);
  assert(templates.some((s) => s.id === 'python'));
});

test('invalid setup options fail before creating files', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'watch-invalid-setup-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  for (const args of [
    ['--systems', 'nodejs,unknown'],
    ['--systems', ''],
    ['--model', 'test-model'],
    ['--provider', 'unknown', '--model', 'test-model'],
    ['--provider', 'openai'],
    ['--poll-minutes', '0'],
    ['--lookback-minutes', '10081'],
    ['--notifications', 'unknown'],
    ['--notifications', 'email'],
    ['--email-from', 'alerts@example.com'],
    ['--notifications', 'email', '--email-from', 'invalid', '--email-to', 'test@example.com'],
  ]) {
    assert.equal(run(['init', '--yes', ...args], dir).code, 1, args.join(' '));
    assert(!existsSync(join(dir, 'security-watch.yaml')));
    assert(!existsSync(join(dir, 'systems.yaml')));
  }
});

test('unattended setup configures notification routes and doctor makes them explicit', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'watch-notification-setup-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const result = run(
    [
      'init',
      '--yes',
      '--notifications',
      'slack,email,slack',
      '--email-from',
      'alerts@example.com',
      '--email-to',
      'first@example.com,second@example.com',
    ],
    dir,
  );
  assert.equal(result.code, 0, result.stderr);
  const cfg = parse(readFileSync(join(dir, 'security-watch.yaml'), 'utf8'));
  for (const category of ['library', 'product', 'news'])
    assert.deepEqual(cfg.policy[category].channels, ['slack', 'email']);
  assert.deepEqual(cfg.policy.health_channels, ['slack', 'email']);
  assert.deepEqual(cfg.notifications.email.to, ['first@example.com', 'second@example.com']);
  const envExample = readFileSync(join(dir, '.env.example'), 'utf8');
  assert.match(envExample, /^SLACK_WEBHOOK_URL=$/m);
  assert.match(envExample, /^SMTP_URL=$/m);
  // Delivery credentials that are not set yet are a warning: scans still work without them.
  const doctor = run(['doctor', '--json'], dir, { SLACK_WEBHOOK_URL: '', SMTP_URL: '' });
  assert.equal(doctor.code, 0);
  const report = JSON.parse(doctor.stdout);
  assert.equal(report.ok, true);
  assert(report.warnings.some((warning) => warning.startsWith('SLACK_WEBHOOK_URL is not set')));
  assert(report.warnings.some((warning) => warning.startsWith('SMTP_URL is not set')));
  const text = run(['doctor'], dir, { SLACK_WEBHOOK_URL: '', SMTP_URL: '' });
  assert.equal(text.code, 0);
  assert.match(text.stdout, /^Security Watch doctor: ready, with warnings$/m);
  assert.match(text.stdout, /^Alerts: slack \(library, product, news, health\); email/m);
  assert.deepEqual(report.notification_channels, ['slack', 'email']);
  assert.deepEqual(report.notification_routes.health, ['slack', 'email']);
  assert(report.missing_environment_variables.includes('SLACK_WEBHOOK_URL'));
  assert(report.missing_environment_variables.includes('SMTP_URL'));
  assert(!existsSync(join(dir, 'data/watch.db')));
});

test('doctor reports disabled notification routes and a failed explicit test explains the destination', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'watch-no-notifications-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  assert.equal(run(['init', '--yes', '--notifications', 'none'], dir).code, 0);
  const doctor = JSON.parse(run(['doctor', '--json'], dir).stdout);
  assert.deepEqual(doctor.notification_channels, []);
  assert(doctor.notices.some((notice) => notice.startsWith('No notification routes')));
  const test = run(['test-notification', '--channel', 'slack'], dir);
  assert.equal(test.code, 2);
  const report = JSON.parse(test.stdout);
  assert.equal(report.channel, 'slack');
  assert.equal(report.status, 'failed');
  assert.equal(report.failed, 1);
  assert.match(report.error, /not configured/);
  assert(!existsSync(join(dir, 'data/watch.db')));
});

test('explicit env files supply credentials as data without exposing values or evaluating shell text', (t) => {
  const f = fixture(t, {
    models: {
      enabled: true,
      analysis: { provider: 'openai', model: 'test-model', api_key_env: 'WATCH_SETUP_KEY' },
    },
  });
  const secret = 'synthetic-private-token';
  const envPath = join(f.dir, '.env');
  const marker = join(f.dir, 'must-not-exist');
  writeFileSync(
    envPath,
    `WATCH_SETUP_KEY=${secret}\nWATCH_CLI_SLACK_TOKEN=https://hooks.slack.com/services/T000/B000/synthetic-webhook\nIGNORED_SHELL=$(touch ${marker})\n`,
    { mode: 0o600 },
  );
  const result = run(['doctor', '--json', '--credentials-file', envPath], f.dir, {
    WATCH_SETUP_KEY: undefined,
    WATCH_CLI_SLACK_TOKEN: undefined,
  });
  assert.equal(result.code, 0, result.stderr);
  assert.equal(JSON.parse(result.stdout).ok, true);
  assert(!result.stdout.includes(secret));
  assert(!result.stderr.includes(secret));
  assert(!existsSync(marker));
  assert(!existsSync(f.db));
  assert.equal(run(['providers', '--credentials-file', envPath], f.dir).code, 1);
});

test('env file access rejects shared permissions and symlinks, and preserves exported values', (t) => {
  const f = fixture(t, {
    models: {
      enabled: true,
      analysis: { provider: 'openai', model: 'test-model', api_key_env: 'WATCH_SETUP_KEY' },
    },
  });
  const envPath = join(f.dir, '.env');
  writeFileSync(envPath, 'WATCH_SETUP_KEY=\nWATCH_CLI_SLACK_TOKEN=\n', { mode: 0o600 });
  const inherited = {
    WATCH_SETUP_KEY: 'synthetic-exported-key',
    WATCH_CLI_SLACK_TOKEN: 'https://hooks.slack.com/services/T000/B000/synthetic-exported-webhook',
  };
  assert.equal(run(['doctor', '--json', '--credentials-file', envPath], f.dir, inherited).code, 0);
  chmodSync(envPath, 0o644);
  assert.equal(run(['doctor', '--json', '--credentials-file', envPath], f.dir, inherited).code, 1);
  chmodSync(envPath, 0o600);
  const link = join(f.dir, 'linked.env');
  symlinkSync(envPath, link);
  assert.equal(run(['doctor', '--json', '--credentials-file', link], f.dir, inherited).code, 1);
  writeFileSync(envPath, 'NODE_TLS_REJECT_UNAUTHORIZED=0\n', { mode: 0o600 });
  assert.equal(run(['doctor', '--json', '--credentials-file', envPath], f.dir, inherited).code, 1);
  writeFileSync(envPath, 'node_tls_reject_unauthorized=0\n', { mode: 0o600 });
  assert.equal(run(['doctor', '--json', '--credentials-file', envPath], f.dir, inherited).code, 1);
  assert(!existsSync(f.db));
});

test(
  'env file loading rejects a named pipe without waiting for a writer',
  { skip: process.platform === 'win32' },
  (t) => {
    const f = fixture(t);
    const path = join(f.dir, 'credentials.pipe');
    const created = spawnSync('mkfifo', [path], { encoding: 'utf8', timeout: 2000 });
    assert.equal(created.status, 0, created.stderr);
    const result = run(['doctor', '--json', '--credentials-file', path], f.dir);
    assert.equal(result.code, 1);
    assert.match(result.stderr, /regular private file/);
    assert(!existsSync(f.db));
  },
);

test('credential files cannot run Node preload code before validation', (t) => {
  const f = fixture(t);
  const envPath = join(f.dir, '.env');
  const marker = join(f.dir, 'preload-ran');
  const preload = join(f.dir, 'preload.mjs');
  writeFileSync(
    preload,
    `import {writeFileSync} from 'node:fs'; writeFileSync(${JSON.stringify(marker)}, 'ran');`,
  );
  writeFileSync(envPath, `NODE_OPTIONS=--import=${preload}\n`, { mode: 0o600 });
  const result = run(['doctor', '--json', '--credentials-file', envPath], f.dir, { NODE_OPTIONS: undefined });
  assert.equal(result.code, 1);
  assert.match(result.stderr, /runtime settings/);
  assert(!existsSync(marker));
  assert(!existsSync(f.db));
});

test('offline fixture dry-run previews findings without database, outbox or worker lock', (t) => {
  const f = fixture(t);
  const result = scan(f, ['--dry-run', '--json']);
  assert.equal(result.code, 0, result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0].applicability, 'affected');
  assert(!existsSync(f.db));
  assert(!existsSync(`${f.db}.lock`));
  assert(!existsSync(`${f.db}.worker-lock`));
  const conflict = scan(f, ['--dry-run', '--notify']);
  assert.equal(conflict.code, 1);
  assert.match(conflict.stderr, /cannot be combined/);
});

test('a dry run prints the alerts as they would read; --json keeps the report', (t) => {
  const f = fixture(t);
  const result = scan(f, ['--dry-run']);
  assert.equal(result.code, 0, result.stderr);
  assert.match(
    result.stdout,
    /^Dry run at .*: 1 finding\(s\), 1 would alert\. Nothing was saved or sent\.$/m,
  );
  assert.match(result.stdout, /^=== \[CRITICAL\] Test parser critical issue ===$/m);
  assert.match(result.stdout, /^Route: notify to slack$/m);
  assert.match(result.stdout, /^Delivery: dry run$/m);
  assert.match(result.stdout, /Use --json for the full report\./);
  assert.throws(() => JSON.parse(result.stdout));
  assert(!existsSync(f.db));
});

test('the console channel is the default of init and prints alerts on standard output', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'watch-console-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const created = run(['init', '--yes'], dir);
  assert.equal(created.code, 0, created.stderr);
  // Nothing needs credentials, so the next steps need no env file.
  assert.doesNotMatch(created.stdout, /--credentials-file/);
  assert.match(created.stdout, /security-watch start {3}\(alerts are printed in this terminal\)/);
  const config = parse(readFileSync(join(dir, 'security-watch.yaml'), 'utf8'));
  assert.deepEqual(config.notifications.console, {});
  for (const category of ['library', 'product', 'news'])
    assert.deepEqual(config.policy[category].channels, ['console']);
  assert.deepEqual(config.policy.health_channels, ['console']);
  assert.equal(config.sources.osv, true);
  assert.equal(config.sources.kev, true);
  assert.equal(config.sources.epss, true);
  const doctor = run(['doctor'], dir);
  assert.equal(doctor.code, 0, doctor.stdout);
  assert.match(doctor.stdout, /^Security Watch doctor: ready$/m);
  assert.match(doctor.stdout, /^Sources: cve\.now, OSV, CISA KEV, EPSS, The Hacker News$/m);
  assert.match(doctor.stdout, /^Alerts: console \(library, product, news, health\)$/m);
  const sent = run(['test-notification', '--channel', 'console'], dir);
  assert.equal(sent.code, 0, sent.stderr);
  assert.match(sent.stdout, /^=== \[LOW\] /m);
  const report = JSON.parse(sent.stdout.slice(sent.stdout.lastIndexOf('\n{') + 1));
  assert.equal(report.channel, 'console');
  assert.equal(report.status, 'accepted');
  // A configuration without a console destination refuses the channel.
  const bare = run(['init', '--yes', '--directory', 'other', '--notifications', 'none'], dir);
  assert.equal(bare.code, 0, bare.stderr);
  const refused = run(
    ['test-notification', '--channel', 'console', '--config', 'other/security-watch.yaml'],
    dir,
  );
  assert.equal(refused.code, 2);
  assert.match(refused.stdout, /Console destination is not configured/);
});

test('a rehearsal of the default setup delivers console alerts to its sink, not to the terminal', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'watch-console-rehearsal-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  assert.equal(run(['init', '--yes'], dir).code, 0);
  const scenario = fileURLToPath(new URL('../examples/rehearsal.json', import.meta.url));
  const result = run(
    [
      'rehearse',
      '--config',
      'security-watch.yaml',
      '--input',
      scenario,
      '--sink',
      'accepted',
      '--output',
      'r.json',
    ],
    dir,
  );
  assert.equal(result.code, 0, result.stderr);
  assert.doesNotMatch(result.stdout, /^=== /m);
  const report = JSON.parse(readFileSync(join(dir, 'r.json'), 'utf8'));
  assert.equal(report.summary.delivery_states.accepted, 1);
  assert.equal(report.summary.delivery_states.failed, 0);
  assert.equal(report.frames[0].deliveries[0].channel, 'console');
});

test('--help groups the commands and hides the evaluation commands until --all', () => {
  const short = run(['--help'], tmpdir());
  assert.equal(short.code, 0);
  for (const group of ['Check a project now', 'Keep watching', 'Inventory:', 'Findings:', 'Maintenance:'])
    assert.match(short.stdout, new RegExp(group));
  assert.doesNotMatch(short.stdout, /pilot-|security-watch rehearse/);
  const all = run(['--help', '--all'], tmpdir());
  assert.match(all.stdout, /security-watch pilot-report/);
  assert.match(all.stdout, /security-watch rehearse/);
});

test('scan persists and replay deduplicates; configuration paths resolve from config directory', (t) => {
  const f = fixture(t);
  const other = join(f.dir, 'elsewhere');
  mkdirSync(other);
  const first = run(['scan', '--config', f.configPath, '--fixture', f.evidencePath], other);
  assert.equal(first.code, 0, first.stderr);
  const finding = JSON.parse(first.stdout).findings[0];
  assert.equal(finding.system_id, 'prod');
  assert(existsSync(f.db));
  assert(!existsSync(join(other, 'state/watch.db')));
  const replay = scan(f);
  assert.equal(replay.code, 0, replay.stderr);
  const jobs = JSON.parse(run(['deliveries'], f.dir).stdout);
  assert.equal(jobs.length, 1);
  assert.equal(jobs[0].status, 'pending');
  assert(!('payload' in jobs[0]));
  assert.equal(JSON.parse(run(['history', finding.id], f.dir).stdout).length, 1);
  assert(!existsSync(`${f.db}.lock`));
});

test('doctor reports variable names without exposing supplied secrets or making requests', (t) => {
  const f = fixture(t, {
    models: {
      enabled: true,
      analysis: { provider: 'openai', model: 'offline-test-model', api_key_env: 'WATCH_CLI_MODEL_SECRET' },
    },
  });
  const secret = 'DO_NOT_PRINT_MODEL_SECRET';
  const webhookSecret = 'DO_NOT_PRINT_SLACK_SECRET';
  const webhook = `https://hooks.slack.com/services/${webhookSecret}`;
  const ready = run(['doctor', '--json'], f.dir, {
    WATCH_CLI_MODEL_SECRET: secret,
    WATCH_CLI_SLACK_TOKEN: webhook,
  });
  assert.equal(ready.code, 0, ready.stderr);
  assert.equal(JSON.parse(ready.stdout).ok, true);
  assert(!ready.stdout.includes(secret));
  assert(!ready.stdout.includes(webhookSecret));
  assert(!ready.stderr.includes(secret));
  assert(!ready.stderr.includes(webhookSecret));
  const missing = run(['doctor', '--json'], f.dir, { WATCH_CLI_MODEL_SECRET: '', WATCH_CLI_SLACK_TOKEN: '' });
  assert.equal(missing.code, 2);
  const report = JSON.parse(missing.stdout);
  assert(report.missing_environment_variables.includes('WATCH_CLI_MODEL_SECRET'));
  assert(!existsSync(f.db));
});

test('read commands and acknowledgement work while an exclusive worker lock is held', (t) => {
  const f = fixture(t);
  const report = scan(f);
  assert.equal(report.code, 0, report.stderr);
  const finding = JSON.parse(report.stdout).findings[0];
  const release = acquireLock(f.db);
  try {
    assert.equal(run(['status'], f.dir).code, 0);
    assert.equal(run(['findings'], f.dir).code, 0);
    const acknowledged = run(['acknowledge', finding.id], f.dir);
    assert.equal(acknowledged.code, 0, acknowledged.stderr);
    assert.equal(JSON.parse(run(['deliveries'], f.dir).stdout)[0].status, 'failed');
    const blocked = scan(f);
    assert.equal(blocked.code, 1);
    assert.match(blocked.stderr, /Another scan or worker/);
    const backup = run(['backup', '--output', join(f.dir, 'live-backup.db')], f.dir);
    assert.equal(backup.code, 0, backup.stderr);
  } finally {
    release();
  }
});

test('backup and history CLI retain findings, outbox, and evidence revisions', (t) => {
  const f = fixture(t);
  const result = scan(f);
  assert.equal(result.code, 0, result.stderr);
  const finding = JSON.parse(result.stdout).findings[0];
  const history = run(['history', finding.id], f.dir);
  assert.equal(history.code, 0, history.stderr);
  assert.equal(JSON.parse(history.stdout)[0].assessment.id, finding.id);
  const destination = join(f.dir, 'backup.db');
  const saved = run(['backup', '--output', destination], f.dir);
  assert.equal(saved.code, 0, saved.stderr);
  const restored = new Store(destination, { readOnly: true });
  try {
    assert.equal(restored.findings().length, 1);
    assert.equal(restored.jobs().length, 1);
    assert.equal(restored.history(finding.id).length, 1);
    assert.equal(restored.evidenceHistory('github', 'GHSA-test-test-test').length, 1);
  } finally {
    restored.close();
  }
  assert.equal(run(['backup', '--output', destination], f.dir).code, 1);
});

test('schema initialization failure releases worker lock before returning an error', (t) => {
  const f = fixture(t);
  mkdirSync(join(f.dir, 'state'));
  writeFileSync(f.db, '', { mode: 0o600 });
  const db = new DatabaseSync(f.db);
  db.exec('PRAGMA user_version=999');
  db.close();
  const result = scan(f);
  assert.equal(result.code, 1);
  assert.match(result.stderr, /newer than supported/);
  assert(!existsSync(`${f.db}.lock`));
  const release = acquireLock(f.db);
  release();
});

test('foreground worker continues with missing model credentials and disabled sources; SIGKILL releases ownership', async (t) => {
  const f = fixture(t, {
    models: {
      enabled: true,
      analysis: { provider: 'openai', model: 'offline-test-model', api_key_env: 'WATCH_CLI_MISSING_MODEL' },
    },
    policy: {
      library: { levels: ['critical'], channels: [] },
      news: { levels: ['high', 'critical'], channels: [] },
      product: { levels: ['high', 'critical'], channels: [] },
      health_channels: [],
    },
    notifications: {},
  });
  const { child, logs } = worker(t, f, { WATCH_CLI_MISSING_MODEL: '' });
  await waitFor(
    () => logs.stdout.includes('running in the foreground') && logs.stdout.includes('"degraded":true'),
  ).catch((error) => {
    t.diagnostic(JSON.stringify(logs));
    throw error;
  });
  assert.equal(child.exitCode, null);
  assert.match(logs.stderr, /Missing environment variables/);
  assert(!logs.stderr.includes('TEST_NETWORK_FORBIDDEN'));
  const status = run(['status'], f.dir);
  assert.equal(status.code, 0, status.stderr);
  assert.equal(JSON.parse(status.stdout).worker_lock, true);
  const findings = JSON.parse(run(['findings'], f.dir).stdout);
  const health = findings.find(
    (finding) => finding.event_id === 'health:credentials' && finding.active !== false,
  );
  assert(health, 'Missing credentials must remain an active health finding after the first scan');
  assert(JSON.parse(status.stdout).last_scan.errors.some((error) => error.source === 'credentials'));
  assert.equal(run(['acknowledge', health.id], f.dir).code, 0);
  child.kill('SIGKILL');
  await waitFor(() => child.signalCode !== null);
  const release = acquireLock(f.db);
  release();
  assert.equal(run(['unlock'], f.dir).code, 0);
});

test('start carries the running time of a worker stopped before a scan into its catch-up grace', async (t) => {
  const f = fixture(t, { notifications: {}, policy: { health_channels: [] } });
  mkdirSync(join(f.dir, 'state'), { recursive: true });
  const workerMeta = () => {
    const db = new DatabaseSync(f.db, { readOnly: true });
    try {
      return JSON.parse(db.prepare("SELECT value FROM metadata WHERE key = 'worker'").get().value);
    } finally {
      db.close();
    }
  };
  const restart = async (lastSeenAgo) => {
    // The previous worker started catching up half an hour before it was last seen.
    const since = new Date(Date.now() - lastSeenAgo - 30 * 60_000).toISOString();
    const seen = new Date(Date.now() - lastSeenAgo).toISOString();
    const store = new Store(f.db);
    store.setMeta(
      'worker',
      JSON.stringify({
        pid: 1,
        status: 'stopped',
        started_at: since,
        catching_up_since: since,
        heartbeat_at: seen,
      }),
    );
    store.setMeta('last_scan', 'null');
    store.close();
    const { child, logs } = worker(t, f);
    await waitFor(() => logs.stdout.includes('running in the foreground')).catch((error) => {
      t.diagnostic(JSON.stringify(logs));
      throw error;
    });
    const meta = workerMeta();
    child.kill('SIGTERM');
    await waitFor(() => child.exitCode !== null || child.signalCode !== null);
    return { since, meta };
  };
  // The previous worker caught up for thirty minutes. Whether it stopped seconds or hours ago, the
  // new one has used those thirty minutes of its hour, and no more.
  for (const lastSeenAgo of [5_000, 2 * 3_600_000]) {
    const { meta } = await restart(lastSeenAgo);
    const used = Date.parse(meta.started_at) - Date.parse(meta.catching_up_since);
    assert.ok(Math.abs(used - 30 * 60_000) < 20_000, `${lastSeenAgo}: ${used}`);
  }
});
