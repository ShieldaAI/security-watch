// A first scan reads a day of cve.now's change listing. On 2026-11-30 that day held about 1,600 new
// records, most about software no inventory has, and reading each one took half an hour. A first
// scan now reads only the records whose listing row may concern the inventory, and later polls read
// the rest in turn.
import test from 'node:test';
import assert from 'node:assert/strict';
import { firstScanMinutes, listingRowTest } from '../dist/cve-now.js';
import { collectSources } from '../dist/sources.js';

const HOUR = 3_600_000;
const NOW = Date.parse('2026-11-30T18:00:00Z');
const iso = (time) => new Date(time).toISOString();
const json = (value) => ({ status: 200, headers: {}, body: JSON.stringify(value) });
const config = {
  news_lookback_minutes: 40,
  poll_interval_minutes: 30,
  inventory_stale_days: 30,
  policy: {},
  sources: {
    cve_now: true,
    hacker_news: false,
    osv: false,
    github: false,
    github_token_env: 'FIRST_SCAN_UNUSED',
    kev: false,
    feeds: [],
  },
};
const system = (components, extra = {}) => ({
  systems: [
    { id: 'prod', name: 'prod', updated_at: iso(NOW), products: [], keywords: [], components, ...extra },
  ],
});
const npm = (name, version = '1.0.0') => ({ id: `npm:${name}`, ecosystem: 'npm', name, version });
const inventory = () => system([npm('alpha')]);
const record = (id, affected = []) => ({
  id,
  status: 'published',
  title: id,
  originalDescription: 'A flaw.',
  affected,
  publishedAt: iso(NOW - 5 * HOUR),
  modifiedAt: iso(NOW - 5 * HOUR),
});
/** A day of the listing: `count` rows about other software, oldest first, and the given extra rows. */
const day = (count, extra = []) => [
  ...Array.from({ length: count }, (_, index) => ({
    id: `CVE-2026-${200000 + index}`,
    title: `Zephyr kernel overflow ${index}`,
    product: 'zephyrproject zephyr',
    publishedAt: iso(NOW - 20 * HOUR + index * 1_000),
  })),
  ...extra,
];
/** cve.now, paged 200 a row as it serves the listing. `detail` may answer a record differently. */
const service =
  (state, listing, detail = () => undefined) =>
  async (url) => {
    const { pathname, searchParams } = new URL(url);
    if (pathname === '/stack') {
      state.lookups = (state.lookups ?? 0) + 1;
      return json({ items: [] });
    }
    if (pathname === '/api/v1/entries') {
      state.pages = (state.pages ?? 0) + 1;
      const offset = Number(searchParams.get('cursor') ?? 0);
      const more = offset + 200 < listing.length;
      return json({
        items: listing.slice(offset, offset + 200),
        has_more: more,
        ...(more ? { next_cursor: String(offset + 200) } : { next_since: iso(NOW - 60_000) }),
      });
    }
    const id = decodeURIComponent(pathname.split('/').pop());
    (state.details ??= []).push(id);
    return detail(id) ?? json(record(id));
  };

test('a listing row concerns the inventory when it names a package or a declared term', () => {
  const concerns = listingRowTest(
    system(
      [
        npm('@budibase/server'),
        npm('express'),
        { id: 'py', ecosystem: 'PyPI', name: 'ruamel-yaml', version: '0.18.0' },
        { id: 'go', ecosystem: 'Go', name: 'github.com/gin-gonic/gin/v2', version: '2.0.0' },
        { id: 'mvn', ecosystem: 'Maven', name: 'org.apache.logging.log4j:log4j-core', version: '2.14.0' },
      ],
      { products: [{ name: 'NGINX', keywords: [] }], keywords: ['Acme Cloud'] },
    ),
  );
  // The product as published: a scoped npm name, a PyPI name with dots, a Go module's owner and
  // name, a Maven artifact.
  assert.equal(concerns('Budibase Server authorization bypass\n@budibase/server'), true);
  assert.equal(concerns('Path traversal\nruamel.yaml'), true);
  assert.equal(concerns('Gin request smuggling\ngin-gonic gin'), true);
  assert.equal(concerns('Apache Log4j Core remote code execution\nApache Log4j'), true);
  assert.equal(concerns('Expressjs open redirect\nexpressjs'), true);
  // Declared products and keywords, as the advisory text is matched against them.
  assert.equal(concerns('F5 NGINX Plus memory corruption\nF5 NGINX Plus'), true);
  assert.equal(concerns('Acme Cloud console XSS\nAcme'), true);
  // Rows about other software, including ones that share only part of a name.
  assert.equal(concerns('Zephyr kernel overflow\nzephyrproject zephyr'), false);
  assert.equal(concerns('Budibase client XSS\n@budibase/client'), false);
  assert.equal(concerns('Gin Rummy game flaw\nexample gin-rummy'), false);
  assert.equal(concerns(''), false);
});

test('a first scan reads only the records whose rows may concern the inventory', async () => {
  const listing = day(1_500, [
    {
      id: 'CVE-2026-300001',
      title: 'Alpha prototype pollution',
      product: 'alpha',
      publishedAt: iso(NOW - 2 * HOUR),
    },
    { id: 'CVE-2026-300002', title: 'Prototype pollution', product: 'alpha', publishedAt: iso(NOW - HOUR) },
  ]);
  const state = {};
  const result = await collectSources(inventory(), config, {}, service(state, listing), NOW, []);
  assert.deepEqual(result.errors, []);
  assert.deepEqual(state.details, ['CVE-2026-300001', 'CVE-2026-300002']);
  // Eight listing pages, one lookup and two records: seconds, not the half hour of 1,502 records.
  assert.equal(state.pages, 8);
  assert.equal(state.lookups, 1);
  const skipped = JSON.parse(result.checkpoints['cve_now:skipped']);
  assert.equal(skipped.length, 1_500);
  assert.deepEqual(skipped[0], ['CVE-2026-200000', NOW - 20 * HOUR, 0]);
  // The checkpoint moves as for any complete poll.
  assert.equal(result.checkpoints.cve_now, iso(NOW));
});

test('later polls read the passed-over records in turn, and find one that concerns the inventory', async () => {
  // A record whose row names other software but whose affected packages include alpha.
  const hidden = 'CVE-2026-200003';
  const listing = day(250);
  const detail = (id) =>
    id === hidden
      ? json(
          record(id, [{ ecosystem: 'npm', package: 'alpha', ranges: [{ introduced: '0', fixed: '1.0.1' }] }]),
        )
      : undefined;
  const first = await collectSources(inventory(), config, {}, service({}, listing, detail), NOW, []);
  assert.equal(JSON.parse(first.checkpoints['cve_now:skipped']).length, 250);
  let checkpoints = first.checkpoints;
  const reads = [];
  let found;
  for (let poll = 1; poll <= 3; poll++) {
    const now = NOW + poll * 30 * 60_000;
    const state = {};
    // Nothing new arrives; the listing has only changes to records that arrived before the checkpoint.
    const result = await collectSources(
      inventory(),
      config,
      checkpoints,
      service(state, [], detail),
      now,
      [],
    );
    assert.deepEqual(result.errors, [], `poll ${poll}`);
    reads.push(state.details?.length ?? 0);
    found ??= result.evidence.find((item) => item.id === `cve_now:${hidden}`);
    checkpoints = result.checkpoints;
  }
  assert.deepEqual(reads, [100, 100, 50]);
  assert.deepEqual(JSON.parse(checkpoints['cve_now:skipped']), []);
  assert.ok(found, 'the hidden record is read on the first later poll');
  assert.deepEqual(found.packages[0], { ecosystem: 'npm', name: 'alpha', range: '<1.0.1', fixed: '1.0.1' });
});

test('a passed-over record that fails is retried a few times and never reported', async () => {
  const failing = 'CVE-2026-200000';
  const gone = 'CVE-2026-200001';
  const listing = day(3);
  const detail = (id) =>
    id === failing
      ? { status: 503, headers: {}, body: '' }
      : id === gone
        ? { status: 404, headers: {}, body: '' }
        : undefined;
  const first = await collectSources(inventory(), config, {}, service({}, listing, detail), NOW, []);
  let checkpoints = first.checkpoints;
  const backlog = [];
  for (let poll = 1; poll <= 3; poll++) {
    const now = NOW + poll * 30 * 60_000;
    const result = await collectSources(inventory(), config, checkpoints, service({}, [], detail), now, []);
    assert.deepEqual(result.errors, [], `poll ${poll}`);
    assert.equal(result.checkpoints.cve_now, iso(now), `poll ${poll}`);
    backlog.push(JSON.parse(result.checkpoints['cve_now:skipped']));
    checkpoints = result.checkpoints;
  }
  // The record the service does not have is dropped at once, the one read is dropped, and the one
  // whose requests fail is kept for three attempts.
  assert.deepEqual(backlog[0], [[failing, NOW - 20 * HOUR, 1]]);
  assert.deepEqual(backlog[1], [[failing, NOW - 20 * HOUR, 2]]);
  assert.deepEqual(backlog[2], []);
});

test('a record whose request gets no answer is asked for once more before the scan reports it', async () => {
  // The canary of 2026-12-03 ended degraded on a first scan because one request failed once.
  const flaky = 'CVE-2026-300001';
  const broken = 'CVE-2026-300002';
  const gone = 'CVE-2026-300003';
  const listing = [flaky, broken, gone].map((id, index) => ({
    id,
    title: `Alpha flaw ${index}`,
    product: 'alpha',
    publishedAt: iso(NOW - (3 - index) * HOUR),
  }));
  let flakyAnswers = 0;
  const detail = (id) => {
    if (id === flaky) return flakyAnswers++ === 0 ? { status: 503, headers: {}, body: '' } : undefined;
    if (id === broken) return { status: 502, headers: {}, body: '' };
    if (id === gone) return { status: 404, headers: {}, body: '' };
    return undefined;
  };
  const state = {};
  const result = await collectSources(inventory(), config, {}, service(state, listing, detail), NOW, []);
  // The record that failed once is read on its second request; the one that always fails is asked
  // for twice; the one the service does not have is not asked for again in this scan. Both are
  // reported and asked for again on the next poll.
  assert.deepEqual(state.details, [flaky, broken, gone, flaky, broken]);
  assert.ok(result.evidence.some((item) => item.id === `cve_now:${flaky}`));
  assert.equal(result.errors.length, 1);
  assert.match(result.errors[0].message, /^2 advisory detail request\(s\) failed/);
});

test('a scan cut short by repeated failures sends nothing more', async () => {
  const listing = Array.from({ length: 4 }, (_, index) => ({
    id: `CVE-2026-30000${index}`,
    title: `Alpha flaw ${index}`,
    product: 'alpha',
    publishedAt: iso(NOW - HOUR + index * 1_000),
  }));
  const state = {};
  const result = await collectSources(
    inventory(),
    config,
    {},
    service(state, listing, () => ({ status: 503, headers: {}, body: '' })),
    NOW,
    [],
  );
  assert.equal(state.details.length, 4);
  assert.equal(result.errors.length, 1);
});

test('a poll with a checkpoint reads every new record, as before', async () => {
  const state = {};
  const listing = day(5).map((row) => ({ ...row, publishedAt: iso(NOW - 10 * 60_000) }));
  const result = await collectSources(
    inventory(),
    config,
    { cve_now: iso(NOW - 30 * 60_000) },
    service(state, listing),
    NOW,
    [],
  );
  assert.deepEqual(result.errors, []);
  assert.equal(state.details.length, 5);
  assert.deepEqual(JSON.parse(result.checkpoints['cve_now:skipped']), []);
});

test('the first-scan estimate grows with the npm versions to look up', () => {
  assert.equal(firstScanMinutes(system([])), 3);
  assert.equal(firstScanMinutes(inventory()), 3);
  const many = system(Array.from({ length: 1_000 }, (_, index) => npm(`package-${index}`)));
  assert.equal(firstScanMinutes(many), 13);
  // One poll looks up at most 1,000 versions.
  const more = system(Array.from({ length: 3_000 }, (_, index) => npm(`package-${index}`)));
  assert.equal(firstScanMinutes(more), 13);
});
