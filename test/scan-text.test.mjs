// The readable scan report that scan --dry-run prints by default.
import test from 'node:test';
import assert from 'node:assert/strict';
import { formatScanReport } from '../dist/scan-text.js';

const finding = (index, priority = 'critical') => ({
  id: `finding-${index}`,
  event_id: `event-${index}`,
  system_id: 'api',
  component_id: 'lock:parser',
  category: 'library',
  applicability: 'affected',
  source_severity: priority,
  priority,
  title: `Parser issue ${index}\nsecond line`,
  summary: 'Offline record.',
  reasons: ['The installed version is in the affected range.'],
  evidence_ids: [],
  urls: ['https://example.com/advisory'],
  exploited: false,
  updated_at: '2026-11-29T00:00:00.000Z',
});
const report = (findings, decisions, extra = {}) => ({
  at: '2026-11-29T00:00:00.000Z',
  completed_at: '2026-11-29T00:01:00.000Z',
  findings,
  decisions,
  degraded: false,
  errors: [],
  notices: [],
  evidence_count: 0,
  coverage: [],
  inventory_drift: [],
  ...extra,
});

test('a dry run with no findings says so and points to --json', () => {
  const text = formatScanReport(report([], {}), { dryRun: true });
  assert.match(
    text,
    /^Dry run at 2026-11-29T00:01:00\.000Z: 0 finding\(s\), 0 would alert\. Nothing was saved or sent\.$/m,
  );
  assert.match(text, /Use --json for the full report\.$/);
  assert.doesNotMatch(text, /Sources:|Problems|Notes:|Recorded without/);
});

test('alerts are printed in full up to a limit, recorded findings are listed, and problems are said', () => {
  const alerting = Array.from({ length: 22 }, (_, index) => finding(index));
  const recorded = Array.from({ length: 17 }, (_, index) => finding(100 + index, 'medium'));
  const decisions = Object.fromEntries([
    ...alerting.map((f, index) => [
      f.id,
      {
        action: index % 2 ? 'digest' : 'notify',
        channels: index === 0 ? [] : ['console', 'slack'],
        reason: 'rule',
      },
    ]),
    ...recorded.map((f) => [f.id, { action: 'record', channels: [], reason: 'below policy' }]),
  ]);
  const text = formatScanReport(
    report([...alerting, ...recorded], decisions, {
      degraded: true,
      errors: [{ source: 'cve_now', message: 'cve.now returned HTTP 503.' }],
      notices: ['AI is disabled.'],
      coverage: [
        { source: 'cve_now', status: 'failed', evidence_count: 0, errors: ['cve.now returned HTTP 503.'] },
        { source: 'osv', status: 'complete', evidence_count: 4, errors: [] },
      ],
    }),
  );
  assert.match(text, /^Scan at .*: 39 finding\(s\), 22 would alert under the current policy\.$/m);
  assert.equal(text.match(/^=== \[CRITICAL\] /gm).length, 20);
  assert.match(text, /^Route: notify to no channel configured$/m);
  assert.match(text, /^Route: digest to console, slack$/m);
  assert.match(text, /^Delivery: not sent yet$/m);
  assert.match(text, /^… and 2 more alert\(s\)\. Use --json to see every one\.$/m);
  assert.match(text, /^Recorded without an alert \(below the alert policy\): 17$/m);
  // A title is one line in the list.
  assert.match(text, /^- \[medium\] Parser issue 100 second line \(api\)$/m);
  assert.match(text, /^- … and 2 more$/m);
  assert.match(text, /^- cve_now: failed, 0 record\(s\)$/m);
  assert.match(text, /^- osv: complete, 4 record\(s\)$/m);
  assert.match(text, /^Problems \(the scan is degraded\):\n- cve_now: cve\.now returned HTTP 503\.$/m);
  assert.match(text, /^Notes:\n- AI is disabled\.$/m);
  const quiet = formatScanReport(
    report([], {}, { errors: [{ source: 'inventory:sbom', message: 'one entry left out' }] }),
    { dryRun: true },
  );
  assert.match(quiet, /^Problems:\n- inventory:sbom: one entry left out$/m);
});

test('console delivery prints the alert once, without control or reordering characters', async () => {
  const { Store } = await import('../dist/store.js');
  const { deliverPending } = await import('../dist/delivery.js');
  const { parseConfig } = await import('../dist/config.js');
  const config = parseConfig({
    version: 1,
    notifications: { console: {} },
    policy: { library: { levels: ['critical'], basis: 'source_severity', channels: ['console'] } },
  });
  const store = new Store(':memory:');
  const unsafe = { ...finding(1), title: 'Parser \u001b[31missue‮ reversed' };
  store.saveAssessment(unsafe, { action: 'notify', channels: ['console'], reason: 'rule' });
  const written = [];
  const noNetwork = async () => {
    throw new Error('no network for console delivery');
  };
  const result = await deliverPending(store, config, noNetwork, {
    consoleWriter: (text) => written.push(text),
  });
  assert.deepEqual(result, { accepted: 1, failed: 0, unknown: 0 });
  assert.equal(written.length, 1);
  assert.match(written[0], /^\n=== \[CRITICAL\] Parser \[31missue reversed ===\n/);
  assert.doesNotMatch(written[0], /[\u001b‮]/);
  // Delivered once: a second run finds nothing due.
  assert.deepEqual(
    await deliverPending(store, config, noNetwork, { consoleWriter: (text) => written.push(text) }),
    {
      accepted: 0,
      failed: 0,
      unknown: 0,
    },
  );
  // A configuration without the console destination fails the job instead of printing.
  const bare = parseConfig({
    version: 1,
    policy: { library: { levels: ['critical'], basis: 'source_severity', channels: [] } },
  });
  const other = new Store(':memory:');
  other.saveAssessment(finding(2), { action: 'notify', channels: ['console'], reason: 'rule' });
  const refused = await deliverPending(other, { ...bare, policy: config.policy }, noNetwork, {
    consoleWriter: () => assert.fail('nothing is printed'),
  });
  assert.equal(refused.failed, 1);
  assert.match(other.jobs()[0].last_error, /Console destination is not configured/);
  store.close();
  other.close();
});
