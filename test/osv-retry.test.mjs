import test from 'node:test';
import assert from 'node:assert/strict';
import { collectSources } from '../dist/sources.js';

const NOW = Date.parse('2027-01-02T12:00:00Z');
const OLD = '2027-01-02T10:00:00.000Z';
const config = {
  news_lookback_minutes: 1440,
  sources: {
    cve_now: false,
    hacker_news: false,
    osv: true,
    github: false,
    github_token_env: 'SECURITY_WATCH_TEST_UNUSED_TOKEN',
    kev: false,
    feeds: [],
  },
};
const inventory = {
  systems: [{ id: 'prod', components: [{ id: 'a', ecosystem: 'npm', name: 'alpha', version: '1.2.3' }] }],
};
const ok = (value) => ({ status: 200, headers: {}, body: JSON.stringify(value) });
const status = (code) => ({ status: code, headers: {}, body: '' });
const dropped = () => {
  throw new Error('secret-transport-details');
};
const ids = (count) => Array.from({ length: count }, (_, index) => `OSV-${index + 1}`);
const advisory = (id) => ({
  id,
  modified: OLD,
  summary: 'Example advisory',
  affected: [
    {
      package: { ecosystem: 'npm', name: 'alpha' },
      ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.2.4' }] }],
    },
  ],
});
/**
 * Scans against an OSV that names `listed`. `fail(id, attempt)` and `failQuery(attempt)` return or
 * throw what OSV does instead of answering; nothing means a good answer.
 */
async function scan(listed, { fail = () => undefined, failQuery = () => undefined, previous = [] } = {}) {
  const requested = [];
  let queries = 0;
  const result = await collectSources(
    inventory,
    config,
    { osv: OLD },
    async (url) => {
      if (url.endsWith('/querybatch'))
        return failQuery(++queries) ?? ok({ results: [{ vulns: listed.map((id) => ({ id })) }] });
      const id = decodeURIComponent(url.split('/').at(-1));
      requested.push(id);
      return fail(id, requested.filter((item) => item === id).length) ?? ok(advisory(id));
    },
    NOW,
    previous,
  );
  return { ...result, requested, queries };
}
const read = (result) => result.evidence.map((item) => item.id.slice(4)).sort();

test('an OSV record whose request gets no answer is read on a second request', async (t) => {
  // The canary of 2027-01-02 ended degraded on a dry run because one request failed once.
  const failures = {
    transport: dropped,
    408: () => status(408),
    500: () => status(500),
    503: () => status(503),
  };
  for (const [name, failure] of Object.entries(failures))
    await t.test(name, async () => {
      const result = await scan(ids(6), {
        fail: (id, attempt) => (id === 'OSV-2' && attempt === 1 ? failure() : undefined),
      });
      assert.deepEqual(result.requested, [...ids(6), 'OSV-2']);
      assert.deepEqual(result.errors, []);
      assert.deepEqual(read(result), ids(6));
      assert.equal(result.coverage.find((item) => item.source === 'osv').status, 'complete');
      assert.equal(result.checkpoints.osv, new Date(NOW).toISOString());
    });
});

test('the only record, or a whole last batch, failing once does not leave the scan incomplete', async (t) => {
  for (const count of [1, 3, 5])
    await t.test(`${count} record(s)`, async () => {
      const last = ids(count).slice(Math.floor((count - 1) / 4) * 4);
      const result = await scan(ids(count), {
        fail: (id, attempt) => (last.includes(id) && attempt === 1 ? dropped() : undefined),
      });
      assert.deepEqual(result.errors, []);
      assert.deepEqual(read(result), ids(count));
    });
});

test('an OSV record that fails twice is reported, and the rest wait for the next scan', async () => {
  const broken = ['OSV-1', 'OSV-5'];
  const result = await scan(ids(8), { fail: (id) => (broken.includes(id) ? dropped() : undefined) });
  assert.deepEqual(result.requested, [...ids(8), 'OSV-1']);
  assert.equal(result.errors.length, 1);
  assert.match(result.errors[0].message, /^2 OSV advisory detail request\(s\) failed/);
  assert.equal(result.checkpoints.osv, OLD);
  assert.equal(result.evidence.length, 6);
  assert.doesNotMatch(JSON.stringify(result), /secret-transport-details/);
});

test('at most four OSV records are asked for again', async () => {
  // One or two failures in every batch of four: five in all.
  const flaky = ['OSV-1', 'OSV-2', 'OSV-5', 'OSV-9', 'OSV-13'];
  const result = await scan(ids(16), {
    fail: (id, attempt) => (flaky.includes(id) && attempt === 1 ? status(503) : undefined),
  });
  assert.deepEqual(result.requested.slice(16), flaky.slice(0, 4));
  assert.match(result.errors[0].message, /^1 OSV advisory detail request\(s\) failed/);
  assert.equal(result.evidence.length, 15);
});

test('an outage, a refusal and an unusable record are not asked for again', async (t) => {
  await t.test('a failed batch with records left unread', async () => {
    const result = await scan(ids(8), {
      fail: (id, attempt) => (attempt === 1 ? status(503) : undefined),
    });
    // Retrying these four could succeed and hide that the other four were never read.
    assert.deepEqual(result.requested, ids(4));
    assert.equal(result.errors.length, 1);
    assert.equal(result.checkpoints.osv, OLD);
  });
  await t.test('repeated failures', async () => {
    const result = await scan(ids(12), {
      fail: (id) => (Number(id.slice(4)) % 4 ? status(503) : undefined),
    });
    assert.deepEqual(result.requested, ids(12));
    assert.match(result.errors[0].message, /^9 OSV/);
  });
  for (const code of [401, 403, 429])
    await t.test(`HTTP ${code} beside a dropped request`, async () => {
      const result = await scan(ids(3), {
        fail: (id) => (id === 'OSV-1' ? dropped() : id === 'OSV-2' ? status(code) : undefined),
      });
      assert.deepEqual(result.requested, ids(3));
      assert.equal(result.errors.length, 1);
    });
  await t.test('a record the query names that is missing or malformed', async () => {
    const result = await scan(ids(3), {
      fail: (id) => (id === 'OSV-1' ? status(404) : id === 'OSV-2' ? ok({ id: 'OSV-other' }) : undefined),
    });
    assert.deepEqual(result.requested, ids(3));
    assert.match(result.errors[0].message, /^2 OSV/);
  });
});

test('a stored OSV record found gone on the second request keeps its last content', async () => {
  const stored = {
    id: 'osv:OSV-gone',
    source: 'osv',
    title: 'Stored advisory',
    packages: [{ ecosystem: 'npm', name: 'alpha' }],
    modified_at: OLD,
    fetched_at: OLD,
  };
  const result = await scan(ids(1), {
    fail: (id, attempt) => (id === 'OSV-gone' ? status(attempt === 1 ? 502 : 404) : undefined),
    previous: [stored],
  });
  assert.deepEqual(result.errors, []);
  const kept = result.evidence.find((item) => item.id === 'osv:OSV-gone');
  assert.equal(kept.title, 'Stored advisory');
  assert.equal(kept.fetched_at, new Date(NOW).toISOString());
});

test('an OSV package query that gets no answer is sent again once per scan', async (t) => {
  await t.test('answered the second time', async () => {
    const result = await scan(ids(1), { failQuery: (attempt) => (attempt === 1 ? dropped() : undefined) });
    assert.equal(result.queries, 2);
    assert.deepEqual(result.errors, []);
    assert.deepEqual(read(result), ids(1));
  });
  await t.test('failing twice', async () => {
    const result = await scan(ids(1), { failQuery: () => status(503) });
    assert.equal(result.queries, 2);
    assert.equal(result.errors.length, 1);
    assert.equal(result.checkpoints.osv, OLD);
  });
  await t.test('refused', async () => {
    const result = await scan(ids(1), { failQuery: () => status(429) });
    assert.equal(result.queries, 1);
    assert.equal(result.errors.length, 1);
  });
});

test('a canceled OSV request ends the scan and is not sent again', async () => {
  let attempts = 0;
  await assert.rejects(
    scan(ids(3), {
      fail: (id) => {
        if (id !== 'OSV-2') return undefined;
        attempts++;
        throw Object.assign(new Error('canceled'), { name: 'AbortError' });
      },
    }),
  );
  assert.equal(attempts, 1);
});
