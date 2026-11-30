// SecurityContext: exploit signals shown with a finding, and VulnCheck's known-exploited list as evidence.
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  attachExploitSignals,
  knownExploitedEvidence,
  parseRecord,
  readFeedState,
  readSecurityContextCache,
  refreshSecurityContext,
} from '../dist/securitycontext.js';
import { parseConfig } from '../dist/config.js';
import { Store } from '../dist/store.js';
import { runScan } from '../dist/engine.js';
import { notificationText, digestText } from '../dist/delivery.js';

const DAY = 86_400_000;
const now = Date.parse('2026-11-29T12:00:00Z');
const iso = (time = now) => new Date(time).toISOString();
const cve = (n) => `CVE-2026-${String(20000 + n)}`;
const API = 'https://api.securitycontext.com';
const FEED_PATH = '/v1/feed';
const TEMPLATE =
  'https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2026/CVE-2026-20001.yaml';

/** A CVE record as the API serves it. */
function record(id, { vulncheck, cisa, exploits = 0, first, template, access, h1 = 0, stated = true } = {}) {
  return {
    found: true,
    cve: id,
    ...(stated ? {} : { stated: false }),
    known_exploited_entries: [
      ...(cisa ? [{ list: 'cisa', added_date: cisa, due_date: null, ransomware_use: false }] : []),
      ...(vulncheck
        ? [{ list: 'vulncheck', added_date: vulncheck, due_date: null, ransomware_use: false }]
        : []),
    ],
    exploitation: {
      known_exploited: Boolean(cisa || vulncheck),
      ...(stated
        ? { known_exploited_by: [...(cisa ? ['cisa'] : []), ...(vulncheck ? ['vulncheck'] : [])] }
        : {}),
      vulncheck_known_exploited_since: vulncheck ?? null,
      public_exploit: exploits > 0,
      public_exploit_count: exploits,
      public_exploit_first_date: first ?? null,
      nuclei_template: template ? { id, url: template } : null,
      initial_access: Boolean(access),
      initial_access_since: access ?? null,
      hackerone_reports: h1,
    },
  };
}

/**
 * A stand-in for the API: `records` maps a CVE to its record options (absent = 404), `feed` is the
 * list of feed items, `fail(path, n)` answers 503.
 */
function api({ records = {}, feed = [], etag, fail = () => false, status } = {}) {
  // Like the real one, the validator changes with the feed's content.
  etag ??= `W/"${feed.length ? JSON.stringify(feed).length : 1}"`;
  const calls = [];
  const http = async (url, options = {}) => {
    calls.push({ url, headers: options.headers ?? {} });
    const parsed = new URL(url);
    assert.equal(parsed.origin, API);
    if (fail(parsed.pathname, calls.length)) return { status: 503, headers: {}, body: '' };
    if (parsed.pathname === FEED_PATH) {
      if (options.headers?.['if-none-match'] === etag) return { status: 304, headers: {}, body: '' };
      return { status: 200, headers: { etag }, body: JSON.stringify({ version: '1.1', items: feed }) };
    }
    if (status) return { status, headers: {}, body: '' };
    const id = /^\/v1\/cves\/(CVE-\d{4}-\d+)$/.exec(parsed.pathname)?.[1];
    assert.ok(id, `only CVE lookups: ${url}`);
    if (!(id in records))
      return { status: 404, headers: {}, body: JSON.stringify({ found: false, code: 'not_found' }) };
    return { status: 200, headers: {}, body: JSON.stringify(record(id, records[id])) };
  };
  const lookups = () => calls.filter((call) => new URL(call.url).pathname !== FEED_PATH);
  return { http, calls, lookups };
}
const feedItem = (id, kind, day) => ({
  id: `${API}/v1/cves/${id}#${kind}:${day}`,
  url: `https://securitycontext.com/cve/${id}`,
  external_url: `${API}/v1/cves/${id}`,
  title: `${id}: ${kind}`,
  date_published: `${day}T00:00:00Z`,
  tags: [kind],
});

test('a record is read into signals; anything malformed is refused', () => {
  const id = cve(1);
  assert.deepEqual(
    parseRecord(
      record(id, {
        vulncheck: '2026-11-20',
        cisa: '2026-11-21',
        exploits: 5,
        first: '2026-11-02',
        template: TEMPLATE,
        access: '2026-11-22',
        h1: 3,
      }),
      id,
    ),
    {
      signals: {
        public_exploits: 5,
        first_public_exploit: '2026-11-02',
        vulncheck_kev: '2026-11-20',
        cisa_kev: '2026-11-21',
        nuclei_template: TEMPLATE,
        initial_access: '2026-11-22',
        hackerone_reports: 3,
      },
      stated: true,
    },
  );
  // The KEV entry stands in when the exploitation block leaves the VulnCheck date out.
  const entryOnly = record(id, { vulncheck: '2026-11-20' });
  entryOnly.exploitation.vulncheck_known_exploited_since = null;
  assert.equal(parseRecord(entryOnly, id).signals.vulncheck_kev, '2026-11-20');
  assert.deepEqual(parseRecord(record(id), id), { signals: { public_exploits: 0 }, stated: true });
  // A record that does not name its lists says nothing about a removal.
  assert.equal(parseRecord(record(id, { stated: false }), id).stated, false);
  // Another CVE's record, a missing record, no exploitation block, not an object.
  assert.equal(parseRecord(record(cve(2)), id), undefined);
  assert.equal(parseRecord({ found: false, cve: id }, id), undefined);
  assert.equal(parseRecord({ found: true, cve: id }, id), undefined);
  assert.equal(parseRecord({ found: true, cve: id, exploitation: [] }, id), undefined);
  assert.equal(parseRecord([], id), undefined);
  assert.equal(parseRecord(null, id), undefined);
  // Fields that are not what they claim are dropped one by one.
  const odd = record(id, { exploits: 3 });
  Object.assign(odd.exploitation, {
    public_exploit_count: -1,
    public_exploit_first_date: '2026-13-45',
    nuclei_template: { url: 'https://evil.example/template.yaml' },
    initial_access_since: 'soon',
    hackerone_reports: 1.5,
    vulncheck_known_exploited_since: 20261120,
  });
  odd.known_exploited_entries = 'none';
  assert.deepEqual(parseRecord(odd, id), { signals: { public_exploits: 0 }, stated: false });
});

test('the stored cache and feed state are read defensively', () => {
  assert.deepEqual(readSecurityContextCache(undefined), {});
  assert.deepEqual(readSecurityContextCache('{oops'), {});
  assert.deepEqual(readSecurityContextCache('[1]'), {});
  const cache = readSecurityContextCache(
    JSON.stringify({
      [cve(1)]: { fetched: now, signals: { public_exploits: 2, vulncheck_kev: '2026-11-20' }, due: true },
      [cve(2)]: { fetched: now, signals: 'many' },
      [cve(3)]: { fetched: 'yesterday' },
      [cve(4)]: { fetched: now, due: 'yes' },
      [cve(5)]: null,
      'GHSA-aaaa-bbbb-cccc': { fetched: now },
    }),
  );
  assert.deepEqual(cache, {
    [cve(1)]: { fetched: now, signals: { public_exploits: 2, vulncheck_kev: '2026-11-20' }, due: true },
    [cve(2)]: { fetched: now },
    [cve(4)]: { fetched: now },
  });
  assert.deepEqual(readFeedState(undefined), { seen: [] });
  assert.deepEqual(readFeedState('{oops'), { seen: [] });
  assert.deepEqual(readFeedState(JSON.stringify({ etag: 'W/"1"', seen: ['a', 2, 'b'] })), {
    etag: 'W/"1"',
    seen: ['a', 'b'],
  });
  // A validator without the entries it stands for would hide them: it is dropped.
  assert.deepEqual(readFeedState(JSON.stringify({ etag: 'W/"1"', seen: [] })), { seen: [] });
  assert.deepEqual(readFeedState(JSON.stringify({ etag: 7, seen: 'a' })), { seen: [] });
});

test('lookups send only CVE identifiers, within a budget, the feed-marked and oldest first', async () => {
  const ids = Array.from({ length: 40 }, (_, i) => cve(i));
  const { http, calls, lookups } = api({ records: { [cve(0)]: { exploits: 1 } } });
  const result = await refreshSecurityContext(
    [...ids, 'GHSA-aaaa-bbbb-cccc', 'not-an-id', cve(1).toLowerCase()],
    {},
    { seen: [] },
    http,
    now,
  );
  assert.equal(calls.length, 31, 'one feed request and 30 lookups');
  for (const call of lookups()) assert.match(new URL(call.url).pathname, /^\/v1\/cves\/CVE-\d{4}-\d+$/);
  assert.equal(new URL(lookups()[0].url).search, '', 'no query: nothing else is sent');
  assert.equal(result.failed, false);
  assert.equal(result.pending, 10);
  assert.deepEqual(result.cache[cve(0)], { fetched: now, signals: { public_exploits: 1 } });
  assert.deepEqual(result.cache[cve(5)], { fetched: now }, 'no record: looked up, nothing found');

  // A week later, the due ones go first: never looked up, then the oldest.
  const stored = {
    ...result.cache,
    [cve(0)]: { fetched: now - 8 * DAY, signals: { public_exploits: 1 } },
    [cve(1)]: { fetched: now - 9 * DAY },
    [cve(2)]: { fetched: now - DAY, due: true },
  };
  const next = api();
  const again = await refreshSecurityContext(ids, stored, result.feed, next.http, now);
  const order = next.lookups().map((call) => new URL(call.url).pathname.split('/').pop());
  assert.deepEqual(order.slice(0, 3), [cve(2), ...ids.slice(30, 32)]);
  assert.ok(order.includes(cve(0)) && order.includes(cve(1)));
  assert.equal(order.indexOf(cve(1)) < order.indexOf(cve(0)), true, 'the oldest first');
  assert.equal(again.cache[cve(2)].due, undefined, 'looked up again: no longer due');
  assert.equal(again.pending, 0);
  // A lookup stamped in the future (a clock that went back) is due.
  const skewed = await refreshSecurityContext(
    [cve(3)],
    { [cve(3)]: { fetched: now + DAY } },
    { seen: [] },
    api().http,
    now,
  );
  assert.equal(skewed.cache[cve(3)].fetched, now);
});

test('the feed marks cached CVEs it lists after the first read, once per entry, and answers 304 unchanged', async () => {
  const [a, b, c] = [cve(1), cve(2), cve(3)];
  const fresh = { fetched: now - DAY };
  const stored = { [a]: { ...fresh }, [b]: { ...fresh } };
  const items = [feedItem(a, 'public_exploit', '2026-11-27')];
  // The first read only records what is there.
  const first = api({ feed: items, etag: 'W/"1"' });
  const one = await refreshSecurityContext([a, b], stored, { seen: [] }, first.http, now);
  assert.equal(first.lookups().length, 0);
  assert.deepEqual(one.feed, { etag: 'W/"1"', seen: [items[0].id] });
  // The same validator: 304, nothing marked.
  const same = api({ feed: items, etag: 'W/"1"' });
  const two = await refreshSecurityContext([a, b], one.cache, one.feed, same.http, now);
  assert.equal(same.calls[0].headers['if-none-match'], 'W/"1"');
  assert.equal(same.lookups().length, 0);
  assert.deepEqual(two.feed, one.feed);
  // New entries: a cached CVE is looked up; an uncached one waits for its own lookup; a malformed
  // entry and one for another host are skipped.
  const changed = [
    feedItem(b, 'vulncheck_known_exploited', '2026-11-29'),
    feedItem(c, 'nuclei_template', '2026-11-29'),
    { ...feedItem(a, 'public_exploit', '2026-11-29'), external_url: 'https://evil.example/v1/cves/' + a },
    { id: 7 },
    null,
    ...items,
  ];
  const later = api({ feed: changed, etag: 'W/"2"', records: { [b]: { vulncheck: '2026-11-29' } } });
  const three = await refreshSecurityContext([a, b], two.cache, two.feed, later.http, now);
  assert.deepEqual(
    later.lookups().map((call) => new URL(call.url).pathname),
    [`/v1/cves/${b}`],
  );
  assert.equal(three.cache[b].signals.vulncheck_kev, '2026-11-29');
  assert.equal(three.cache[c], undefined);
  assert.equal(three.feed.etag, 'W/"2"');
  assert.equal(three.feed.seen.length, 4);
  // An entry already acted on does not mark its CVE again.
  const repeat = api({ feed: changed, etag: 'W/"3"' });
  await refreshSecurityContext([a, b], three.cache, three.feed, repeat.http, now);
  assert.equal(repeat.lookups().length, 0);
});

test('a failed feed or lookup stops cleanly and keeps what was known', async () => {
  const [a, b] = [cve(1), cve(2)];
  const old = { fetched: now - 8 * DAY, signals: { public_exploits: 4 } };
  // Feed down: the weekly lookups still run.
  const down = api({ fail: (path) => path === FEED_PATH, records: { [a]: { exploits: 6 } } });
  const one = await refreshSecurityContext([a], { [a]: old }, { seen: ['x'], etag: 'e' }, down.http, now);
  assert.equal(one.feedFailed, true);
  assert.equal(one.failed, false);
  assert.deepEqual(one.feed, { seen: ['x'], etag: 'e' }, 'the feed state stays for the next read');
  assert.equal(one.cache[a].signals.public_exploits, 6);
  // The rate limit ends the lookups; the rest keep their earlier signals.
  const limited = api({ status: 429 });
  const two = await refreshSecurityContext([a, b], { [a]: old, [b]: old }, { seen: [] }, limited.http, now);
  assert.equal(two.failed, true);
  assert.equal(limited.lookups().length, 1);
  assert.deepEqual(two.cache[a], old);
  assert.equal(two.pending, 2);
  // A body that is not a record, or a feed that is not one.
  const broken = async (url) =>
    new URL(url).pathname === FEED_PATH
      ? { status: 200, headers: {}, body: JSON.stringify({ items: 'none' }) }
      : { status: 200, headers: {}, body: JSON.stringify({ found: true, cve: a }) };
  const three = await refreshSecurityContext([a], {}, { seen: [] }, broken, now);
  assert.equal(three.feedFailed, true);
  assert.equal(three.failed, false);
  assert.equal(three.skipped, 1);
  assert.deepEqual(three.cache[a], { fetched: 0, failures: 1, failed_at: now });
  const thrown = await refreshSecurityContext(
    [a],
    {},
    { seen: [] },
    async () => {
      throw new Error('network down');
    },
    now,
  );
  assert.equal(thrown.failed, true);
  assert.equal(thrown.feedFailed, true);
  // A feed that answers 200 without a validator keeps no validator.
  const plain = async (url) =>
    new URL(url).pathname === FEED_PATH
      ? {
          status: 200,
          headers: {},
          body: JSON.stringify({ items: [feedItem(a, 'public_exploit', '2026-11-29')] }),
        }
      : { status: 404, headers: {}, body: '' };
  const four = await refreshSecurityContext([a], {}, { seen: [] }, plain, now);
  assert.deepEqual(four.feed, { seen: [feedItem(a, 'public_exploit', '2026-11-29').id] });
});

test('unused lookups are kept for 30 days, the most recent first', async () => {
  const stored = {
    [cve(1)]: { fetched: now - 29 * DAY, signals: { public_exploits: 1 } },
    [cve(2)]: { fetched: now - 31 * DAY },
    [cve(3)]: { fetched: now + DAY },
  };
  const result = await refreshSecurityContext([], stored, { seen: [] }, api().http, now);
  assert.deepEqual(Object.keys(result.cache), [cve(1)]);
});

test('VulnCheck listings become known-exploited evidence; a delisting withdraws it; a relisting returns', () => {
  const id = cve(1);
  const listed = { [id]: { fetched: now, signals: { public_exploits: 0, vulncheck_kev: '2026-11-20' } } };
  const [evidence] = knownExploitedEvidence(listed, [], now);
  assert.equal(evidence.id, `securitycontext:${id}`);
  assert.equal(evidence.kind, 'kev');
  assert.equal(evidence.exploited, true);
  assert.deepEqual(evidence.aliases, [id]);
  assert.equal(evidence.published_at, '2026-11-20T00:00:00.000Z');
  assert.equal(evidence.url, `https://securitycontext.com/cve/${id}`);
  // CISA alone, or nothing listed: no evidence.
  assert.deepEqual(
    knownExploitedEvidence(
      { [id]: { fetched: now, signals: { public_exploits: 3, cisa_kev: '2026-11-20' } } },
      [],
      now,
    ),
    [],
  );
  // Unchanged a day later: the same revision.
  const [same] = knownExploitedEvidence(listed, [evidence], now + DAY);
  assert.equal(same.modified_at, evidence.modified_at);
  assert.equal(same.fetched_at, iso(now + DAY));
  // A lookup after the evidence was last read finds it off the list: withdrawn, newer.
  const off = { [id]: { fetched: now + 2 * DAY, signals: { public_exploits: 0 } } };
  const [withdrawn] = knownExploitedEvidence(off, [same], now + 2 * DAY);
  assert.equal(withdrawn.withdrawn, true);
  assert.equal(withdrawn.exploited, false);
  assert.ok(Date.parse(withdrawn.modified_at) > Date.parse(same.modified_at));
  assert.match(withdrawn.description, /no longer on the list/);
  // Nothing to say again while it stays off, or before a lookup newer than the evidence.
  assert.deepEqual(knownExploitedEvidence(off, [withdrawn], now + 3 * DAY), []);
  assert.deepEqual(knownExploitedEvidence({ [id]: { fetched: now - DAY } }, [same], now + 3 * DAY), []);
  // Listed again: newer than the withdrawal.
  const [back] = knownExploitedEvidence(listed, [withdrawn], now + 4 * DAY);
  assert.equal(back.withdrawn, undefined);
  assert.ok(Date.parse(back.modified_at) > Date.parse(withdrawn.modified_at));
  // A different listing date is a new revision.
  const [moved] = knownExploitedEvidence(
    { [id]: { fetched: now, signals: { public_exploits: 0, vulncheck_kev: '2026-11-25' } } },
    [evidence],
    now,
  );
  assert.ok(Date.parse(moved.modified_at) > Date.parse(evidence.modified_at));
});

test('a finding shows the signals of its CVE that says the most', () => {
  const cache = {
    [cve(1)]: { fetched: now, signals: { public_exploits: 50 } },
    [cve(2)]: { fetched: now, signals: { public_exploits: 1, nuclei_template: TEMPLATE } },
    [cve(3)]: { fetched: now, signals: { public_exploits: 0 } },
  };
  const finding = { id: 'f', exploit_signals: { cve: cve(9), public_exploits: 9, checked: '2026-01-01' } };
  assert.deepEqual(attachExploitSignals(finding, cache, [cve(1), cve(2), cve(3)]).exploit_signals, {
    cve: cve(2),
    public_exploits: 1,
    nuclei_template: TEMPLATE,
    checked: '2026-11-29',
  });
  assert.equal(attachExploitSignals(finding, cache, [cve(3), cve(4)]).exploit_signals, undefined);
  for (const signals of [
    { vulncheck_kev: '2026-11-20' },
    { cisa_kev: '2026-11-20' },
    { initial_access: '2026-11-20' },
    { hackerone_reports: 2 },
  ])
    assert.ok(
      attachExploitSignals(
        finding,
        { [cve(5)]: { fetched: now, signals: { public_exploits: 0, ...signals } } },
        [cve(5)],
      ).exploit_signals,
    );
});

test('one CVE that keeps failing waits and does not hold the others back', async () => {
  const ids = [cve(1), cve(2), cve(3), cve(4)];
  const bad = cve(1);
  const failing = (extra = {}) =>
    api({
      records: Object.fromEntries(ids.filter((id) => id !== bad).map((id) => [id, { exploits: 1 }])),
      ...extra,
    });
  // Every kind of bad answer for one record: a server error, a body that is not its record.
  const kinds = [
    async (url) => ({ status: 503, headers: {}, body: '' }),
    async (url) => ({ status: 200, headers: {}, body: JSON.stringify(record(cve(9))) }),
    async (url) => ({ status: 200, headers: {}, body: 'not json' }),
  ];
  for (const answer of kinds) {
    const base = failing();
    const http = async (url, options) =>
      new URL(url).pathname === `/v1/cves/${bad}` ? answer(url) : base.http(url, options);
    const one = await refreshSecurityContext(ids, {}, { seen: [] }, http, now);
    assert.equal(one.failed, false);
    assert.equal(one.skipped, 1);
    for (const id of ids.slice(1)) assert.deepEqual(one.cache[id].signals, { public_exploits: 1 });
    assert.equal(one.cache[bad].failures, 1);
    // It waits a day, then two, …: not looked up the next hour, looked up after a day.
    const hour = await refreshSecurityContext(ids, one.cache, one.feed, http, now + 3_600_000);
    assert.equal(hour.skipped, 0);
    assert.equal(hour.pending, 0);
    const day = await refreshSecurityContext(ids, one.cache, one.feed, http, now + DAY);
    assert.equal(day.cache[bad].failures, 2);
    const stillWaiting = await refreshSecurityContext(ids, day.cache, day.feed, http, now + 2 * DAY);
    assert.equal(stillWaiting.skipped, 0, 'two days after the first: one day into a two-day pause');
  }
  // A stored record that succeeds again is back to normal; its earlier signals were kept meanwhile.
  const kept = {
    fetched: now - 8 * DAY,
    signals: { public_exploits: 4 },
    failures: 3,
    failed_at: now - 5 * DAY,
  };
  const back = await refreshSecurityContext(
    [bad],
    { [bad]: kept },
    { seen: [] },
    api({ records: { [bad]: { exploits: 5 } } }).http,
    now,
  );
  assert.deepEqual(back.cache[bad], { fetched: now, signals: { public_exploits: 5 } });
  // Three failures in a row are an outage: the lookups of the scan end.
  const outage = api({ status: 500 });
  const down = await refreshSecurityContext(ids, {}, { seen: [] }, outage.http, now);
  assert.equal(down.failed, true);
  assert.equal(down.skipped, 3);
  assert.equal(outage.lookups().length, 3);
  // The cache keeps the failure counts.
  const read = readSecurityContextCache(JSON.stringify(down.cache));
  assert.deepEqual(read[cve(1)], { fetched: 0, failures: 1, failed_at: now });
  assert.deepEqual(
    readSecurityContextCache(
      JSON.stringify({ [cve(1)]: { fetched: now, failures: -1, failed_at: now, unlisted: 'yes' } }),
    ),
    { [cve(1)]: { fetched: now } },
  );
});

test('a listing is taken back only when two records in a row say so', async () => {
  const id = cve(1);
  const listed = { fetched: now - 8 * DAY, signals: { public_exploits: 2, vulncheck_kev: '2026-11-20' } };
  // Missing for a while (404): nothing changes.
  const gone = await refreshSecurityContext([id], { [id]: listed }, { seen: [] }, api().http, now);
  assert.deepEqual(gone.cache[id], { fetched: now, signals: listed.signals });
  // A record that does not name its lists: the listing stands.
  const vague = await refreshSecurityContext(
    [id],
    { [id]: listed },
    { seen: [] },
    api({ records: { [id]: { exploits: 3, stated: false } } }).http,
    now,
  );
  assert.deepEqual(vague.cache[id], {
    fetched: now,
    signals: { public_exploits: 3, vulncheck_kev: '2026-11-20' },
  });
  // The first record that says "not on the list": kept, looked up again next scan.
  const off = api({ records: { [id]: { exploits: 3 } } });
  const once = await refreshSecurityContext([id], { [id]: listed }, { seen: [] }, off.http, now);
  assert.deepEqual(once.cache[id], {
    fetched: now,
    signals: { public_exploits: 3, vulncheck_kev: '2026-11-20' },
    unlisted: true,
    due: true,
  });
  assert.deepEqual(knownExploitedEvidence(once.cache, [], now).length, 1, 'still evidence');
  // Listed again meanwhile: back to normal.
  const relisted = await refreshSecurityContext(
    [id],
    once.cache,
    { seen: [] },
    api({ records: { [id]: { vulncheck: '2026-11-20' } } }).http,
    now + 3_600_000,
  );
  assert.equal(relisted.cache[id].unlisted, undefined);
  assert.equal(relisted.cache[id].signals.vulncheck_kev, '2026-11-20');
  // The second says the same: taken back.
  const twice = await refreshSecurityContext([id], once.cache, { seen: [] }, off.http, now + 3_600_000);
  assert.deepEqual(twice.cache[id], { fetched: now + 3_600_000, signals: { public_exploits: 3 } });
});

test('an empty feed answer keeps what was seen; a listing date ahead of the clock counts as today', async () => {
  const id = cve(1);
  const state = { etag: 'W/"1"', seen: ['a'] };
  const empty = async (url) =>
    new URL(url).pathname === FEED_PATH
      ? { status: 200, headers: { etag: 'W/"2"' }, body: JSON.stringify({ items: [] }) }
      : { status: 404, headers: {}, body: '' };
  const result = await refreshSecurityContext([id], {}, state, empty, now);
  assert.deepEqual(result.feed, state);
  const [evidence] = knownExploitedEvidence(
    { [id]: { fetched: now, signals: { public_exploits: 0, vulncheck_kev: '2099-01-01' } } },
    [],
    now,
  );
  assert.equal(evidence.modified_at, iso(now));
  assert.equal(evidence.published_at, iso(now));
});

test('lookups and the feed follow no redirect to another host', async () => {
  const seen = [];
  await refreshSecurityContext(
    [cve(1)],
    {},
    { seen: [] },
    async (url, options) => {
      seen.push(options.allowedRedirectOrigins);
      return { status: 404, headers: {}, body: '' };
    },
    now,
  );
  assert.deepEqual(seen, [[API], [API]]);
});

// Scans.
const advisory = (id, severity = 'medium') => ({
  id: `cve_now:${id}`,
  source: 'cve_now',
  kind: 'advisory',
  title: `${id} in alpha`,
  url: `https://cve.now/${id}`,
  description: 'Overflow in alpha.',
  aliases: [id],
  severity,
  modified_at: iso(),
  fetched_at: iso(),
  packages: [{ ecosystem: 'npm', name: 'alpha', range: '<2.0.0' }],
});
const scanConfig = (securitycontext) =>
  parseConfig({
    version: 1,
    poll_interval_minutes: 1440,
    // Scans weeks apart with one inventory: it must not turn stale.
    inventory_stale_days: 90,
    sources: { cve_now: false, hacker_news: false, osv: false, github: false, kev: false, securitycontext },
    policy: { library: { levels: ['critical'], basis: 'source_severity', channels: ['console'] } },
    notifications: { console: {} },
  });
const inventory = {
  systems: [
    {
      id: 'prod',
      name: 'Production',
      environment: 'production',
      exposure: 'internet',
      criticality: 'high',
      updated_at: iso(),
      components: [{ id: 'alpha', ecosystem: 'npm', name: 'alpha', version: '1.0.0' }],
      products: [],
      keywords: [],
    },
  ],
};

test('a VulnCheck listing marks the finding exploited and alerts once; signals alone send nothing', async () => {
  const store = new Store(':memory:');
  const id = cve(42);
  store.saveEvidence([advisory(id)], {});
  const state = { records: { [id]: { exploits: 3, first: '2026-11-01' } }, feed: [] };
  const http = (...args) => api(state).http(...args);
  const first = await runScan({ config: scanConfig(true), inventory, store, http, now });
  const finding = store.findings().find((item) => item.event_id === id);
  assert.equal(finding.exploited, false);
  assert.equal(finding.exploit_signals.public_exploits, 3);
  assert.equal(first.decisions[finding.id].action, 'record', 'a medium advisory with exploits: recorded');
  // Only the sources this test turns off are reported; SecurityContext adds no error.
  assert.deepEqual(
    first.errors.map((error) => error.source),
    ['sources'],
  );
  const jobs = store.jobs().length;
  const revisions = store.history(finding.id).length;

  // More public exploits: shown, no new revision, nothing sent.
  state.records[id] = { exploits: 7, first: '2026-11-01' };
  state.feed = [feedItem(id, 'public_exploit', '2026-11-29')];
  for (const at of [now + 8 * DAY, now + 16 * DAY]) {
    // The advisory source stays current, as it does between real scans.
    store.saveEvidence([{ ...advisory(id), fetched_at: iso(at) }], {});
    await runScan({ config: scanConfig(true), inventory, store, http, now: at });
  }
  const counted = store.findings().find((item) => item.event_id === id);
  assert.equal(counted.exploit_signals.public_exploits, 7);
  assert.equal(store.history(finding.id).length, revisions, 'no new revision');
  assert.equal(store.jobs().length, jobs, 'no new delivery');

  // VulnCheck lists it, the feed says so: looked up in the same scan, exploited, priority high,
  // sent by the exploited override.
  state.records[id] = { exploits: 7, first: '2026-11-01', vulncheck: '2026-12-15' };
  state.feed = [feedItem(id, 'vulncheck_known_exploited', '2026-12-15'), ...state.feed];
  const later = now + 17 * DAY;
  store.saveEvidence([{ ...advisory(id), fetched_at: iso(later) }], {});
  const escalated = await runScan({ config: scanConfig(true), inventory, store, http, now: later });
  const exploited = store.findings().find((item) => item.event_id === id);
  assert.equal(exploited.exploited, true);
  assert.equal(exploited.priority, 'high');
  assert.ok(exploited.evidence_ids.includes(`securitycontext:${id}`));
  assert.equal(escalated.decisions[exploited.id].action, 'notify');
  assert.equal(store.jobs().length, jobs + 1, 'one alert');
  const { text } = notificationText(store.jobs().at(-1));
  assert.match(text, /Known exploitation reported\./);
  assert.match(
    text,
    new RegExp(
      `Exploit signals for ${id} \\(SecurityContext, 2026-12-16\\): on VulnCheck's known exploited list since 2026-12-15; 7 public exploit`,
    ),
  );

  // The same listing next scan: nothing new.
  store.saveEvidence([{ ...advisory(id), fetched_at: iso(later + 3_600_000) }], {});
  await runScan({ config: scanConfig(true), inventory, store, http, now: later + 3_600_000 });
  assert.equal(store.jobs().length, jobs + 1);

  // Taken off the list. The feed lists additions only: the weekly lookup notices, and a second
  // lookup in the next scan confirms it. Then the finding is no longer exploited; under this policy
  // a medium finding without the mark is recorded, so nothing is sent.
  state.records[id] = { exploits: 7, first: '2026-11-01' };
  const scanAt = async (at) => {
    store.saveEvidence([{ ...advisory(id), fetched_at: iso(at) }], {});
    await runScan({ config: scanConfig(true), inventory, store, http, now: at });
    return store.findings().find((item) => item.event_id === id);
  };
  assert.equal((await scanAt(later + 2 * DAY)).exploited, true, 'not due yet');
  assert.equal((await scanAt(later + 8 * DAY)).exploited, true, 'first record off the list: kept');
  const calmed = await scanAt(later + 8 * DAY + 3_600_000);
  assert.equal(calmed.exploited, false);
  assert.equal(calmed.priority, 'medium');
  assert.equal(store.jobs().length, jobs + 1);
});

test('a failed SecurityContext read is a notice, not degraded monitoring', async () => {
  const store = new Store(':memory:');
  const id = cve(43);
  store.saveEvidence([advisory(id)], {});
  await runScan({
    config: scanConfig(true),
    inventory,
    store,
    http: api({ records: { [id]: { exploits: 2 } } }).http,
    now,
  });
  store.saveEvidence([{ ...advisory(id), fetched_at: iso(now + 8 * DAY) }], {});
  const report = await runScan({
    config: scanConfig(true),
    inventory,
    store,
    http: async () => ({ status: 503, headers: {}, body: '' }),
    now: now + 8 * DAY,
  });
  assert.ok(
    report.notices.some((notice) =>
      /SecurityContext could not be read completely \(1 CVE lookup\(s\) failed and are tried again later; change feed unavailable\)/.test(
        notice,
      ),
    ),
  );
  assert.equal(
    report.errors.some((error) => /securitycontext/i.test(`${error.source} ${error.message}`)),
    false,
  );
  assert.equal(store.findings().find((item) => item.event_id === id).exploit_signals.public_exploits, 2);
  // Only the feed down: said as such.
  store.saveEvidence([{ ...advisory(id), fetched_at: iso(now + 9 * DAY) }], {});
  const feedOnly = await runScan({
    config: scanConfig(true),
    inventory,
    store,
    http: api({ fail: (path) => path === FEED_PATH }).http,
    now: now + 9 * DAY,
  });
  assert.ok(feedOnly.notices.some((notice) => /change feed unavailable/.test(notice)));
});

test('more CVEs than a scan looks up wait for the next scan, and the report says so', async () => {
  const store = new Store(':memory:');
  const ids = Array.from({ length: 32 }, (_, i) => cve(100 + i));
  store.saveEvidence(
    ids.map((id) => advisory(id)),
    {},
  );
  const report = await runScan({ config: scanConfig(true), inventory, store, http: api().http, now });
  assert.ok(report.notices.some((notice) => /2 CVE\(s\) wait for a lookup in a later scan/.test(notice)));
});

test('with SecurityContext off nothing is requested and nothing is shown; a retired finding drops its signals', async () => {
  const store = new Store(':memory:');
  const id = cve(44);
  store.saveEvidence([advisory(id)], {});
  const calls = [];
  await runScan({
    config: scanConfig(false),
    inventory,
    store,
    http: async (url) => {
      calls.push(url);
      return { status: 503, headers: {}, body: '' };
    },
    now,
  });
  assert.deepEqual(calls, []);
  assert.equal(store.findings()[0].exploit_signals, undefined);
  assert.equal(scanConfig(undefined).sources.securitycontext, false, 'off by default');

  const other = new Store(':memory:');
  other.saveEvidence([advisory(id)], {});
  await runScan({
    config: scanConfig(true),
    inventory,
    store: other,
    http: api({ records: { [id]: { exploits: 1 } } }).http,
    now,
  });
  assert.ok(other.findings()[0].exploit_signals);
  const gone = {
    ...inventory,
    systems: [{ ...inventory.systems[0], components: [], updated_at: iso(now + DAY) }],
  };
  await runScan({
    config: scanConfig(true),
    inventory: gone,
    store: other,
    http: api().http,
    now: now + DAY,
  });
  const retired = other.findings().find((item) => item.event_id === id);
  assert.equal(retired.active, false);
  assert.equal(retired.exploit_signals, undefined);
});

test('alerts and digests show the signals in one line', () => {
  const assessment = {
    id: 'f',
    event_id: cve(1),
    system_id: 'prod',
    category: 'library',
    applicability: 'affected',
    source_severity: 'high',
    priority: 'high',
    title: 'Alpha overflow',
    summary: 'Overflow.',
    reasons: [],
    evidence_ids: [],
    urls: [],
    exploited: true,
    updated_at: iso(),
    exploit_signals: {
      cve: cve(1),
      public_exploits: 120,
      first_public_exploit: '2026-11-01',
      vulncheck_kev: '2026-11-20',
      nuclei_template: TEMPLATE,
      initial_access: '2026-11-21',
      hackerone_reports: 4,
      checked: '2026-11-29',
    },
  };
  const job = (a = assessment, id = 'job-1') => ({
    id,
    finding_id: a.id,
    revision: 1,
    channel: 'console',
    payload: JSON.stringify({ assessment: a, reason: 'r' }),
    status: 'pending',
    attempts: 0,
    available_at: now,
  });
  const line = `Exploit signals for ${cve(1)} (SecurityContext, 2026-11-29): on VulnCheck's known exploited list since 2026-11-20; initial-access exploit published 2026-11-21; at least 100 public exploit(s) or proof(s) of concept, the first 2026-11-01; a nuclei detection template exists; 4 HackerOne report(s)`;
  assert.ok(notificationText(job()).text.includes(line));
  assert.ok(digestText([job(), job(assessment, 'job-2')]).text.includes(line));
  const quiet = {
    ...assessment,
    exploit_signals: { cve: cve(1), public_exploits: 2, checked: '2026-11-29' },
  };
  assert.match(notificationText(job(quiet)).text, /\): 2 public exploit\(s\) or proof\(s\) of concept$/m);
  for (const signals of [undefined, 'odd', { cve: cve(1), public_exploits: 0, checked: '2026-11-29' }])
    assert.doesNotMatch(
      notificationText(job({ ...assessment, exploit_signals: signals })).text,
      /Exploit signals/,
    );
});
