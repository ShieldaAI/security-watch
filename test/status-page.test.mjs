// The status page: what it says, that nothing in it can act, and that it is replaced safely.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runInNewContext } from 'node:vm';
import { parseConfig } from '../dist/config.js';
import { runScan } from '../dist/engine.js';
import {
  renderStatusPage,
  statusPageErrors,
  updateStatusPage,
  writeStatusPage,
} from '../dist/status-page.js';
import { Store } from '../dist/store.js';

const cli = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
const now = Date.parse('2026-12-29T12:00:00Z');
const HOSTILE = `<script>alert(1)</script>"' onload='x' </style><img src=x onerror=alert(1)>`;
const offline = { cve_now: false, hacker_news: false, osv: false, github: false, kev: false };
const configOf = (file) =>
  parseConfig({ version: 1, sources: offline, ...(file ? { status_page: { file } } : {}) });
const folder = (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'watch-page-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
};
const inventory = (name = 'Shop') => ({
  systems: [
    {
      id: 'shop',
      name,
      owner: name,
      updated_at: new Date(now).toISOString(),
      components: [{ id: 'dep', ecosystem: 'npm', name: 'dep', version: '1.0.0', note: name }],
      products: [],
      keywords: [],
    },
  ],
});
const advisory = (overrides = {}) => ({
  id: 'osv:GHSA-aaaa-bbbb-cccc',
  source: 'osv',
  kind: 'advisory',
  title: 'Flaw in dep',
  url: 'https://example.com/advisory',
  description: 'It is bad.',
  aliases: ['GHSA-aaaa-bbbb-cccc'],
  severity: 'critical',
  modified_at: '2026-12-28T12:00:00Z',
  fetched_at: new Date(now).toISOString(),
  packages: [{ ecosystem: 'npm', name: 'dep', range: '<2.0.0', fixed: '2.0.0' }],
  ...overrides,
});
async function scanned(t, evidence = [], options = {}) {
  const store = new Store(':memory:');
  t.after(() => store.close());
  const config = options.config ?? configOf();
  await runScan({ config, inventory: options.inventory ?? inventory(), store, fixture: evidence, now });
  return { store, config };
}

test('findings, systems and the state of monitoring are on the page', async (t) => {
  const { store, config } = await scanned(t, [advisory()]);
  const page = renderStatusPage(store, config, now);
  assert.match(page, /Act on now \(1\)/);
  assert.match(page, /Flaw in dep/);
  assert.match(page, /<strong>Fix:<\/strong> 2\.0\.0/);
  assert.match(page, /href="https:\/\/example\.com\/advisory"/);
  assert.match(page, /Watched systems \(1\)/);
  const last = JSON.parse(store.getMeta('last_scan'));
  store.setMeta('last_scan', JSON.stringify({ ...last, notices: ['Part of <it> is not compared.'] }));
  const noted = renderStatusPage(store, config, now);
  assert.match(noted, /complete, with the notes below/);
  assert.match(noted, /Part of &lt;it&gt; is not compared/);
  store.setMeta('last_scan', JSON.stringify(last));
  const [finding] = store.findings();
  store.suppress(finding.id, Date.parse('2100-01-01T00:00:00Z'), 'known');
  const quiet = renderStatusPage(store, config, now);
  assert.match(quiet, /Act on now \(0\)/);
  assert.match(quiet, /1 suppressed/);
});

test('before the first scan and after a failed one the page does not look clean', (t) => {
  const store = new Store(':memory:');
  t.after(() => store.close());
  assert.match(renderStatusPage(store, configOf(), now), /No completed scan is recorded/);
  store.setMeta(
    'last_scan',
    JSON.stringify({
      at: new Date(now).toISOString(),
      degraded: true,
      errors: [{ source: 'x', message: HOSTILE }],
    }),
  );
  const page = renderStatusPage(store, configOf(), now);
  assert.match(page, /Monitoring is incomplete/);
  assert.doesNotMatch(page, /<img/);
});

test('hostile text stays text, and only plain https links are links', async (t) => {
  const { store, config } = await scanned(
    t,
    [
      advisory({ title: HOSTILE, description: HOSTILE, url: 'https://example.com/"onmouseover="x' }),
      advisory({
        id: 'osv:GHSA-aaaa-bbbb-dddd',
        aliases: ['GHSA-aaaa-bbbb-dddd'],
        url: 'http://plain.example.com/',
      }),
    ],
    { inventory: inventory(HOSTILE) },
  );
  for (const finding of store.findings())
    store.saveAssessment(
      {
        ...finding,
        urls: ['javascript:alert(1)', 'https://a:b@example.com/', 'https://example.com/\u202ex'],
        updated_at: new Date(now + 1).toISOString(),
      },
      { action: 'record', channels: [], reason: '' },
    );
  const page = renderStatusPage(store, config, now);
  assert.equal(page.match(/<script/g).length, 1);
  assert.equal(page.match(/<\/style>/g).length, 1);
  assert.doesNotMatch(page, /<img|javascript:|a:b@|href="http:|\u202e/);
  assert.match(page, /&lt;script&gt;/);
});

test('the policy of the page allows its own script and style only, and the script works', async (t) => {
  const { store, config } = await scanned(t);
  const page = renderStatusPage(store, config, now);
  const policy = /Content-Security-Policy" content="([^"]+)"/.exec(page)[1];
  const hashOf = (text) => `'sha256-${createHash('sha256').update(text).digest('base64')}'`;
  const [, style] = /<style>([\s\S]*?)<\/style>/.exec(page);
  const script = page.split('<script>')[1].split('</script>')[0];
  assert.equal(
    policy,
    `default-src 'none'; style-src ${hashOf(style)}; script-src ${hashOf(script)}; base-uri 'none'; form-action 'none'`,
  );
  const due = /data-due="([^"]+)"/.exec(page)[1];
  assert.equal(Date.parse(due), now + config.poll_interval_minutes * 120_000);
  for (const [at, hidden] of [
    [now, true],
    [Date.parse(due) + 1, false],
  ]) {
    const element = { dataset: { due }, hidden: undefined };
    runInNewContext(script, {
      document: { getElementById: () => element },
      setInterval: () => {},
      Date: { now: () => at, parse: Date.parse },
    });
    assert.equal(element.hidden, hidden);
  }
});

test(
  'the file is replaced in one step and keeps its mode; another file is left alone',
  { skip: process.platform === 'win32' },
  async (t) => {
    const dir = folder(t);
    const { store, config } = await scanned(t);
    const page = renderStatusPage(store, config, now);
    const path = join(dir, 'new/index.html');
    writeStatusPage(path, page);
    assert.equal(statSync(path).mode & 0o777, 0o600);
    chmodSync(path, 0o644);
    symlinkSync(path, join(dir, 'link.html'));
    writeStatusPage(join(dir, 'link.html'), page.replace('Shop', 'Other'));
    assert.equal(statSync(path).mode & 0o777, 0o644);
    assert.match(readFileSync(path, 'utf8'), /Other/);
    assert.deepEqual(readdirSync(join(dir, 'new')), ['index.html']);
    writeFileSync(join(dir, 'mine.html'), '<p>mine</p>');
    assert.throws(() => writeStatusPage(join(dir, 'mine.html'), page), /not a status page/);
    assert.equal(readFileSync(join(dir, 'mine.html'), 'utf8'), '<p>mine</p>');
  },
);

test('a page that cannot be written makes the next scan degraded until it can', async (t) => {
  const dir = folder(t);
  const config = configOf(join(dir, 'index.html'));
  const { store } = await scanned(t, [], { config });
  mkdirSync(join(dir, 'index.html'));
  assert.match(updateStatusPage(store, config, now), /could not be written/);
  assert.equal(statusPageErrors(store, config)[0].source, 'status-page');
  const report = await runScan({
    config,
    inventory: inventory(),
    store,
    fixture: [],
    now: now + 1,
    problems: statusPageErrors(store, config),
  });
  assert.equal(report.degraded, true);
  rmSync(join(dir, 'index.html'), { recursive: true });
  assert.equal(updateStatusPage(store, config, now), undefined);
  assert.deepEqual(statusPageErrors(store, config), []);
});

test('scan writes the configured page and page writes one on demand', (t) => {
  const dir = folder(t);
  const run = (...args) =>
    spawnSync(process.execPath, [cli, ...args], { cwd: dir, encoding: 'utf8', timeout: 30_000 });
  writeFileSync(join(dir, 'systems.json'), JSON.stringify(inventory()));
  writeFileSync(
    join(dir, 'security-watch.yaml'),
    JSON.stringify({
      version: 1,
      inventory: './systems.json',
      database: './watch.db',
      sources: offline,
      status_page: { file: './status/index.html' },
    }),
  );
  run('scan', '--dry-run');
  assert.throws(() => statSync(join(dir, 'status/index.html')));
  run('scan');
  assert.match(readFileSync(join(dir, 'status/index.html'), 'utf8'), /All sources are disabled/);
  const made = run('page', '--output', 'other.html');
  assert.equal(made.status, 0, made.stderr);
  assert.match(made.stdout, /behind a login/);
  assert.match(run('page').stderr, /Name the page/);
});
