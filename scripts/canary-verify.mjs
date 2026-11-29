#!/usr/bin/env node
// Checks the reports of the daily canary (.github/workflows/canary.yml). The canary project pins
// minimist 1.2.5 (CVE-2021-44906, critical) and lodash 4.17.20 (CVE-2021-23337, high), so both must
// be found, and every source the default setup turns on must have answered in full.
import { readFileSync } from 'node:fs';

const [kind, path] = process.argv.slice(2);
const report = JSON.parse(readFileSync(path, 'utf8'));
const problems = [];
const expected = [
  ['minimist', 'CVE-2021-44906'],
  ['lodash', 'CVE-2021-23337'],
];

if (kind === 'check') {
  if (report.degraded) problems.push(`check is degraded: ${JSON.stringify(report.errors)}`);
  for (const source of ['osv', 'kev'])
    if (!report.sources?.includes(source)) problems.push(`check did not use ${source}`);
  for (const [name, cve] of expected)
    if (!report.findings.some((f) => f.package?.name === name && [f.id, ...(f.aliases ?? [])].includes(cve)))
      problems.push(`check did not report ${cve} for ${name}`);
} else if (kind === 'scan') {
  if (report.degraded) problems.push(`scan is degraded: ${JSON.stringify(report.errors)}`);
  for (const source of ['cve_now', 'osv', 'kev']) {
    const receipt = report.coverage.find((r) => r.source === source);
    if (!receipt) problems.push(`scan did not read ${source}`);
    else if (receipt.status !== 'complete')
      problems.push(`${source} is ${receipt.status}: ${receipt.errors.join(' ')}`);
  }
  if (!(report.coverage.find((r) => r.source === 'cve_now')?.evidence_count > 0))
    problems.push('cve.now returned no records');
  const text = (finding) => JSON.stringify(finding);
  for (const [name, cve] of expected)
    if (
      !report.findings.some(
        (f) => f.applicability === 'affected' && text(f).includes(cve) && text(f).includes(name),
      )
    )
      problems.push(`scan did not find ${cve} for ${name}`);
  const alerts = Object.values(report.decisions).filter((d) => d.action !== 'record').length;
  if (!alerts) problems.push('scan would send no alert');
} else {
  problems.push('usage: canary-verify.mjs check|scan REPORT.json');
}

if (problems.length) {
  for (const problem of problems) console.error(`::error::${problem}`);
  process.exit(1);
}
console.log(`canary ${kind}: ok`);
