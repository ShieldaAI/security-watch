import { createHash, randomBytes } from 'node:crypto';
import {
  chmodSync,
  chownSync,
  closeSync,
  mkdirSync,
  openSync,
  readSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join } from 'node:path';
import { decide } from './assessment.js';
import { refreshCoverage } from './coverage.js';
import { checkHealth } from './health.js';
import type { Store } from './store.js';
import type { Assessment, Category, Config, CoverageReceipt, Inventory } from './types.js';
import { severityRank, singleLine, timestamp } from './util.js';

/**
 * One HTML file with what the monitor knows, to put on an internal web server. It holds no buttons and
 * loads nothing: every text comes from advisories, news or the inventory and is escaped.
 */

/** The first bytes of every page: a file without them is not replaced. */
const MARK = '<!doctype html><!-- Security Watch status page -->';
const WRITE_ERROR = 'status_page:error';
/** Findings written out in full; the rest are counted. */
const MAX_FINDINGS = 200;
const MAX_ROWS = 500;

const STYLE = `
:root{color-scheme:light dark;--bg:#fbfbfa;--card:#fff;--text:#1d1f21;--soft:#5b6168;--line:#dcdfe3;--link:#0b57a4;--bad:#a3161b;--badbg:#fdecec;--warn:#7a4a00;--warnbg:#fff3dc;--ok:#1c6236;--okbg:#e6f4ea}
@media (prefers-color-scheme:dark){:root{--bg:#141618;--card:#1c1f22;--text:#e7e9eb;--soft:#a3abb3;--line:#33383d;--link:#85b8f0;--bad:#ff9a9a;--badbg:#3b1c1e;--warn:#f1c06f;--warnbg:#38290f;--ok:#8ed3a5;--okbg:#17321f}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:16px/1.5 system-ui,sans-serif}
main{max-width:64rem;margin:0 auto;padding:1.5rem 1rem 4rem}
h1{font-size:1.5rem;margin:0 0 .25rem}h2{font-size:1.15rem;margin:2.25rem 0 .75rem}h3{font-size:1rem;margin:0;overflow-wrap:anywhere}
p{margin:.35rem 0;overflow-wrap:anywhere}ul{margin:.35rem 0;padding-left:1.25rem}li{overflow-wrap:anywhere}a{color:var(--link)}
.soft{color:var(--soft)}
.state{border-radius:.5rem;padding:.75rem 1rem;margin:1rem 0}
.state p:first-child{font-weight:600;margin-top:0}
.ok{background:var(--okbg);color:var(--ok)}.bad{background:var(--badbg);color:var(--bad)}.warn{background:var(--warnbg);color:var(--warn)}
article{background:var(--card);border:1px solid var(--line);border-radius:.5rem;padding:.85rem 1rem;margin:.6rem 0}
#stopped:not([hidden])~.ok{display:none}
.tag{display:inline-block;font-size:.8rem;font-weight:600;border-radius:.25rem;padding:.05rem .45rem;margin-right:.35rem;background:var(--line);color:var(--text)}
.tag.critical,.tag.high{background:var(--badbg);color:var(--bad)}.tag.medium{background:var(--warnbg);color:var(--warn)}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:.45rem .9rem .45rem 0;border-bottom:1px solid var(--line);vertical-align:top}th{font-size:.85rem;color:var(--soft)}
summary{cursor:pointer}code{font:.9em ui-monospace,monospace;overflow-wrap:anywhere}
`;
/** The page is a file: without this a monitor that stopped last week would still look healthy. */
const SCRIPT = `(function(){var e=document.getElementById('stopped');function c(){e.hidden=Date.now()<=Date.parse(e.dataset.due)}c();setInterval(c,60000)})()`;
const digest = (text: string) => `'sha256-${createHash('sha256').update(text).digest('base64')}'`;

const ENTITIES: Record<string, string> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
};
const text = (value: unknown, max = 1000): string =>
  singleLine(typeof value === 'string' ? value : String(value ?? ''), max).replace(
    /[&<>"']/g,
    (char) => ENTITIES[char]!,
  );
const time = (value: string | undefined | null): string => {
  const at = value ? Date.parse(value) : NaN;
  if (!Number.isFinite(at)) return 'never';
  const iso = new Date(at).toISOString();
  return `<time datetime="${iso}">${iso.slice(0, 16).replace('T', ' ')} UTC</time>`;
};
/** A link only when it is shown exactly as it is written, over https and without credentials. */
function link(value: string): string | undefined {
  try {
    const url = new URL(value);
    if (url.protocol !== 'https:' || url.username || url.password) return undefined;
    if (value.length > 500 || singleLine(value, 501) !== value) return undefined;
    return `<a href="${text(value)}" rel="noreferrer noopener">${text(`${url.hostname}${url.pathname}`, 100)}</a>`;
  } catch {
    return undefined;
  }
}
const plural = (count: number, one: string, more = `${one}s`) => `${count} ${count === 1 ? one : more}`;

const CATEGORY: Record<Category, string> = {
  library: 'Library',
  product: 'Product',
  news: 'News',
  malware: 'Malware',
  health: 'Monitoring',
  agent_tool: 'Agent tool',
};

function findingCard(finding: Assessment, note: string): string {
  const where = finding.location;
  const system = where?.system ?? finding.system_id;
  // The members of a group of changes; a single change has its reasons in the summary already.
  const more =
    finding.category === 'agent_tool'
      ? finding.reasons.filter((reason) => !finding.summary.includes(reason))
      : [];
  const links = finding.urls
    .map(link)
    .filter((value) => value !== undefined)
    .slice(0, 3);
  return `<article><p><span class="tag ${text(finding.priority, 20)}">${text(finding.priority, 20)}</span><span class="tag">${
    CATEGORY[finding.category] ?? 'Other'
  }</span>${finding.exploited ? '<span class="tag critical">known exploited</span>' : ''}${note ? `<span class="soft">${text(note)}</span>` : ''}</p>
<h3>${text(finding.title, 300)}</h3>
<p>${text(finding.summary, 900)}</p>
<p><strong>Where:</strong> ${text(system, 200)}${where?.owner ? ` (owner: ${text(where.owner, 100)})` : ''}${
    where?.component ? `, ${text(where.component, 200)}` : ''
  }${where?.component_note ? `, ${text(where.component_note, 300)}` : ''}</p>
${finding.applicability === 'unknown' && finding.category !== 'health' ? '<p><strong>Applies:</strong> not confirmed for your version; check by hand.</p>\n' : ''}${
    finding.fix ? `<p><strong>Fix:</strong> ${text(finding.fix, 600)}</p>\n` : ''
  }${
    more.length
      ? `<ul>${more
          .slice(0, 20)
          .map((reason) => `<li>${text(reason, 400)}</li>`)
          .join('')}${more.length > 20 ? `<li>and ${more.length - 20} more</li>` : ''}</ul>\n`
      : ''
  }<p class="soft">${links.length ? `${links.join(', ')}. ` : ''}Details: <code>security-watch explain ${text(finding.id, 200)}</code></p></article>`;
}

const rows = (head: string[], body: string[][]) =>
  `<div class="scroll"><table><thead><tr>${head.map((name) => `<th scope="col">${name}</th>`).join('')}</tr></thead><tbody>${body
    .slice(0, MAX_ROWS)
    .map((cells) => `<tr>${cells.map((cell) => `<td>${cell}</td>`).join('')}</tr>`)
    .join(
      '',
    )}</tbody></table></div>${body.length > MAX_ROWS ? `<p class="soft">and ${body.length - MAX_ROWS} more</p>` : ''}`;

/**
 * The policy for the page: its levels decide, also for a monitor without an alert channel, where the
 * page may be the only thing anybody reads. News stays off until it has a channel.
 */
function pagePolicy(config: Config): Config {
  const shown = <T extends { channels: Config['policy']['health_channels'] }>(rule: T): T =>
    rule.channels.length ? rule : { ...rule, channels: ['console'] };
  const { policy } = config;
  return {
    ...config,
    policy: {
      ...policy,
      library: shown(policy.library),
      product: shown(policy.product),
      ...(policy.agent_tools ? { agent_tools: shown(policy.agent_tools) } : {}),
    },
  };
}

/** The page as text, from what the last scan saved. */
export function renderStatusPage(store: Store, config: Config, now = Date.now()): string {
  const health = checkHealth(store, config, now, false);
  const lastScan = JSON.parse(store.getMeta('last_scan') ?? 'null') as {
    at?: string;
    errors?: { source?: string; message?: string }[];
    notices?: string[];
  } | null;
  const notices = lastScan?.notices ?? [];
  const inventory = JSON.parse(store.getMeta('inventory:baseline') ?? 'null') as Inventory | null;
  const coverage = refreshCoverage(
    JSON.parse(store.getMeta('source:coverage') ?? '[]') as CoverageReceipt[],
    now,
  );
  const policy = pagePolicy(config);
  const urgent: string[] = [];
  const review: string[] = [];
  const perSystem = new Map<string, number>();
  const below: string[][] = [];
  let recorded = 0;
  let suppressed = 0;
  const active = store
    .findings()
    .filter((finding) => finding.active !== false && !finding.withdrawn)
    .sort(
      (a, b) =>
        severityRank[b.priority] - severityRank[a.priority] ||
        Number(b.exploited) - Number(a.exploited) ||
        a.title.localeCompare(b.title),
    );
  const problems = active.filter((finding) => finding.category === 'health').length;
  for (const finding of active) {
    if (finding.category === 'health') continue;
    const controls = store.controls(finding.id, now);
    if (controls?.suppressed) {
      suppressed++;
      continue;
    }
    const { action } = decide(finding, policy);
    if (action === 'record') {
      if (finding.category === 'news' || finding.applicability === 'not_affected') recorded++;
      else
        below.push([
          `<span class="tag ${text(finding.priority, 20)}">${text(finding.priority, 20)}</span>`,
          text(finding.title, 200),
          `${text(finding.location?.system ?? finding.system_id, 100)}${finding.location?.component ? `, ${text(finding.location.component, 120)}` : ''}`,
          text(finding.fix ?? 'none listed', 200),
        ]);
      continue;
    }
    perSystem.set(finding.system_id, (perSystem.get(finding.system_id) ?? 0) + 1);
    (action === 'notify' ? urgent : review).push(
      findingCard(finding, controls?.acknowledged ? 'acknowledged' : ''),
    );
  }
  const scanAt = lastScan?.at ? Date.parse(lastScan.at) : NaN;
  // The same limit the health check uses: two intervals without a completed scan.
  const due = timestamp(
    (Number.isFinite(scanAt) ? scanAt : now) + Math.max(120_000, config.poll_interval_minutes * 120_000),
  );
  const issues = [
    ...health.issues,
    ...(lastScan?.errors ?? []).map((error) => `${error.source ?? 'monitor'}: ${error.message ?? 'failed'}`),
  ];
  const { delivery } = health;
  const undelivered = [
    delivery.failed ? `${delivery.failed} failed` : '',
    delivery.unknown ? `${delivery.unknown} with an unknown result` : '',
    delivery.overdue_pending ? `${delivery.overdue_pending} overdue` : '',
  ].filter(Boolean);
  const cards = (list: string[], limit: number) =>
    `${list.slice(0, limit).join('\n')}${list.length > limit ? `<p>and ${list.length - limit} more: <code>security-watch status</code> counts them all.</p>` : ''}`;
  const aside = [
    recorded ? `${recorded} news items or advisories that do not apply` : '',
    suppressed ? `${suppressed} suppressed` : '',
    problems ? plural(problems, 'monitoring problem') : '',
  ].filter(Boolean);

  return `${MARK}
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src ${digest(STYLE)}; script-src ${digest(SCRIPT)}; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><meta name="referrer" content="no-referrer">
<title>Security Watch: ${urgent.length ? `${urgent.length} to act on` : 'status'}</title><style>${STYLE}</style></head>
<body><main><h1>Security Watch</h1>
<p class="soft">Last scan ${time(lastScan?.at)}. Page written ${time(timestamp(now))}. The next scan is due by ${time(due)}.</p>
<div class="state bad" id="stopped" data-due="${due}" role="alert" hidden><p>The monitor may have stopped.</p><p>No scan has updated this page since it was due. What follows is old.</p></div>
<noscript><p>This browser runs no scripts: compare the due time above with the time now. After it, the monitor may have stopped.</p></noscript>
${
  issues.length
    ? `<div class="state warn"><p>Monitoring is incomplete, so a short list is not a clean result.</p><ul>${issues
        .slice(0, 20)
        .map((issue) => `<li>${text(issue, 400)}</li>`)
        .join('')}</ul></div>`
    : notices.length
      ? '<div class="state warn"><p>The last scan was complete, with the notes below.</p></div>'
      : `<div class="state ok"><p>The last scan was complete.</p><p>${
          urgent.length ? 'What it found is below.' : 'Nothing it found needs action now.'
        }</p></div>`
}
${undelivered.length ? `<div class="state bad"><p>Alerts that did not arrive: ${undelivered.join(', ')}.</p><p>See <code>security-watch deliveries</code>.</p></div>` : ''}
<h2>Act on now (${urgent.length})</h2>
${urgent.length ? cards(urgent, MAX_FINDINGS) : '<p>Nothing.</p>'}
<h2>For review (${review.length})</h2>
${review.length ? cards(review, MAX_FINDINGS) : '<p>Nothing.</p>'}
${
  below.length
    ? `<h2>Below the alert level (${below.length})</h2>\n<details><summary>Show them: they apply, but the alert policy does not send them</summary>${rows(['Priority', 'Finding', 'Where', 'Fix'], below)}</details>`
    : ''
}
${aside.length ? `<p class="soft">Not listed: ${aside.join(', ')}.</p>` : ''}
${
  notices.length
    ? `<h2>Notes from the last scan (${notices.length})</h2>\n<ul>${notices
        .slice(0, 50)
        .map((notice) => `<li>${text(notice, 500)}</li>`)
        .join('')}</ul>`
    : ''
}
<h2>Watched systems (${inventory?.systems.length ?? 0})</h2>
${
  inventory?.systems.length
    ? rows(
        ['System', 'Owner', 'Components', 'Listed findings', 'Inventory from'],
        inventory.systems.map((system) => [
          text(system.name, 200),
          text(system.owner ?? '', 100),
          String((system.components?.length ?? 0) + (system.products?.length ?? 0)),
          String(perSystem.get(system.id) ?? 0),
          time(system.updated_at),
        ]),
      )
    : '<p>None yet.</p>'
}
<h2>Sources (${coverage.length})</h2>
${
  coverage.length
    ? rows(
        ['Source', 'Last read', 'Last complete', 'State'],
        coverage.map((receipt) => [
          text(receipt.source, 200),
          text(receipt.status, 20),
          time(receipt.last_success_at),
          text(receipt.freshness, 20),
        ]),
      )
    : '<p>None read yet.</p>'
}
</main><script>${SCRIPT}</script></body></html>
`;
}

/** Whether a file starts the way this application's pages do. */
function ownPage(path: string): boolean {
  const file = openSync(path, 'r');
  try {
    const start = Buffer.alloc(MARK.length);
    const length = readSync(file, start, 0, start.length, 0);
    return length === 0 || start.toString('utf8', 0, length) === MARK;
  } finally {
    closeSync(file);
  }
}

/**
 * Replaces the page in one step, so a reader never gets half of it. A new file is readable by its
 * owner only; the mode of an existing one is kept, so it has to be opened up for a web server once.
 */
export function writeStatusPage(path: string, page: string): void {
  mkdirSync(dirname(path), { recursive: true });
  let target = path;
  let mode = 0o600;
  let owner: { uid: number; gid: number } | undefined;
  try {
    target = realpathSync(path);
    const stat = statSync(target);
    if (!stat.isFile()) throw new Error(`${path} is not a file.`);
    if (!ownPage(target)) throw new Error(`${path} exists and is not a status page; name another file.`);
    mode = stat.mode & 0o777;
    owner = stat;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
  }
  const temporary = join(dirname(target), `.status-${randomBytes(8).toString('hex')}.tmp`);
  try {
    writeFileSync(temporary, page, { flag: 'wx', mode: 0o600 });
    if (owner && statSync(temporary).gid !== owner.gid)
      try {
        // A web server may have been given access by group.
        chownSync(temporary, statSync(temporary).uid, owner.gid);
      } catch {
        // Not one of this user's groups: the bits meant for it must not go to another group.
        mode &= 0o707;
      }
    chmodSync(temporary, mode);
    renameSync(temporary, target);
  } catch (error) {
    rmSync(temporary, { force: true });
    throw error;
  }
}

/** Writes the configured page after a scan. A failure is kept for the next scan to report. */
export function updateStatusPage(store: Store, config: Config, now = Date.now()): string | undefined {
  if (!config.status_page) return undefined;
  let problem = '';
  try {
    writeStatusPage(config.status_page.file, renderStatusPage(store, config, now));
  } catch (error) {
    problem = `The status page could not be written: ${singleLine((error as Error).message, 300)}`;
  }
  if (problem || store.getMeta(WRITE_ERROR)) store.setMeta(WRITE_ERROR, problem, now);
  return problem || undefined;
}
/** The failure of the last write as an error of this scan: a page nobody updates looks calm. */
export function statusPageErrors(store: Store, config: Config): { source: string; message: string }[] {
  const message = config.status_page && store.getMeta(WRITE_ERROR);
  return message ? [{ source: 'status-page', message }] : [];
}
