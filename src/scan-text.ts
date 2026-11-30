import { notificationText } from './delivery.js';
import type { ScanReport } from './engine.js';

/** Alerts printed in full; the rest are counted. The JSON report (--json) has every one. */
const MAX_ALERTS = 20;
/** Findings recorded without an alert that are listed by title. */
const MAX_RECORDED = 15;

/**
 * A scan report as a person reads it: each alert as it would be delivered, then what was recorded
 * without an alert, how each source did, and what is wrong. `scan --json` prints the report itself.
 */
export function formatScanReport(report: ScanReport, options: { dryRun?: boolean } = {}): string {
  const lines: string[] = [];
  const alerting = report.findings.filter((finding) => report.decisions[finding.id]?.action !== 'record');
  const recorded = report.findings.filter((finding) => report.decisions[finding.id]?.action === 'record');
  lines.push(
    `${options.dryRun ? 'Dry run' : 'Scan'} at ${report.completed_at}: ${report.findings.length} finding(s), ${
      alerting.length
    } would alert${options.dryRun ? '' : ' under the current policy'}.${
      options.dryRun ? ' Nothing was saved or sent.' : ''
    }`,
  );
  for (const finding of alerting.slice(0, MAX_ALERTS)) {
    const decision = report.decisions[finding.id]!;
    const { subject, text } = notificationText({
      id: options.dryRun ? 'dry run' : 'not sent yet',
      finding_id: finding.id,
      channel: decision.channels[0] ?? 'console',
      payload: JSON.stringify({ assessment: finding, reason: decision.reason, mode: decision.action }),
      status: 'pending',
      attempts: 0,
      available_at: 0,
    });
    const route = decision.channels.length ? decision.channels.join(', ') : 'no channel configured';
    lines.push(
      '',
      `=== ${subject} ===`,
      `Route: ${decision.action} to ${route}`,
      ...text.split('\n').slice(1),
    );
  }
  if (alerting.length > MAX_ALERTS)
    lines.push('', `… and ${alerting.length - MAX_ALERTS} more alert(s). Use --json to see every one.`);
  if (recorded.length) {
    lines.push('', `Recorded without an alert (below the alert policy): ${recorded.length}`);
    for (const finding of recorded.slice(0, MAX_RECORDED))
      lines.push(
        `- [${finding.priority}] ${finding.title.replace(/\s+/g, ' ').slice(0, 160)} (${finding.system_id})`,
      );
    if (recorded.length > MAX_RECORDED) lines.push(`- … and ${recorded.length - MAX_RECORDED} more`);
  }
  if (report.coverage.length) {
    lines.push('', 'Sources:');
    for (const receipt of report.coverage)
      lines.push(`- ${receipt.source}: ${receipt.status}, ${receipt.evidence_count} record(s)`);
  }
  if (report.errors.length) {
    lines.push('', report.degraded ? 'Problems (the scan is degraded):' : 'Problems:');
    for (const error of report.errors) lines.push(`- ${error.source}: ${error.message.slice(0, 400)}`);
  }
  if (report.notices.length) {
    lines.push('', 'Notes:');
    for (const notice of report.notices) lines.push(`- ${notice}`);
  }
  lines.push('', 'Use --json for the full report.');
  return lines.join('\n');
}
