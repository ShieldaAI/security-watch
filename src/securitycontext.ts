import type { Assessment, Evidence, ExploitSignals, HttpClient } from './types.js';
import { timestamp } from './util.js';

/**
 * SecurityContext (ProjectDiscovery's open dataset, api.securitycontext.com): what is known about
 * exploiting a CVE. Two uses:
 *
 * - Shown with a finding, like EPSS, and never part of its conclusion: the number of public
 *   exploits and the date of the first, a nuclei template, an initial-access exploit, HackerOne
 *   reports.
 * - VulnCheck's known-exploited list, which CISA's catalog does not cover, read through it. A CVE on
 *   that list becomes known-exploited evidence like a CISA KEV entry: the finding is marked
 *   exploited, its priority rises to at least high, and the policy's exploited override applies.
 *
 * Only CVE identifiers are sent; never package names, versions or anything from the inventory.
 * Anonymous use allows 60 requests a minute per address: a scan sends at most MAX_REQUESTS lookups
 * and one request for the change feed, which is not rate limited and is answered 304 when unchanged.
 */
const API = 'https://api.securitycontext.com';
const SITE = 'https://securitycontext.com';
/** The feed kinds that can change what this module reads; severity changes and NVD rejections cannot. */
const FEED = `${API}/v1/feed?format=json&changed=known_exploited,vulncheck_known_exploited,public_exploit,nuclei_template,initial_access_published`;
/** Lookups per scan; the rest wait for the next scan. Half the anonymous per-minute allowance. */
const MAX_REQUESTS = 30;
/** A CVE is looked up again after a week, or sooner when the feed lists a change for it. */
const REFRESH_MS = 7 * 86_400_000;
/** Identifiers kept at most. */
const MAX_IDENTIFIERS = 5_000;
/** A CVE no current finding needs is kept this long after its last lookup. */
const KEEP_UNUSED_MS = 30 * 86_400_000;
/** Feed entry identifiers remembered, so an entry marks its CVE for a lookup once. */
const MAX_SEEN = 1_000;
const CVE = /^CVE-\d{4}-\d{4,19}$/;
const DATE = /^\d{4}-\d{2}-\d{2}$/;
const TEMPLATE = /^https:\/\/github\.com\/projectdiscovery\/nuclei-templates\/blob\/[\w./-]{1,300}\.ya?ml$/;
const MAX_COUNT = 10_000_000;
const DAY = 86_400_000;
/** Consecutive failed lookups that end the lookups of a scan: the service is down, not one record. */
const MAX_CONSECUTIVE_FAILURES = 3;

/** What a lookup found, before it is tied to a finding. */
export type Signals = Omit<ExploitSignals, 'cve' | 'checked'>;

/** One cached lookup: signals, or none when the dataset has no record of the CVE. */
export interface SecurityContextEntry {
  /** Local time of the lookup, in milliseconds. */
  fetched: number;
  signals?: Signals;
  /** The change feed listed this CVE after the lookup: look it up again at the next chance. */
  due?: true;
  /**
   * The last lookup's record said the CVE is not on VulnCheck's list while the one before had it.
   * The listing is kept until a second lookup says the same.
   */
  unlisted?: true;
  /** Failed lookups in a row; the CVE is tried again after a growing pause, up to a week. */
  failures?: number;
  /** Local time of the last failed lookup, in milliseconds. */
  failed_at?: number;
}
export type SecurityContextCache = Record<string, SecurityContextEntry>;

/** The change feed's validator and the entries already acted on. */
export interface FeedState {
  etag?: string;
  seen: string[];
}

export interface SecurityContextRefresh {
  cache: SecurityContextCache;
  feed: FeedState;
  /** The lookups stopped on the rate limit or an outage; earlier results are kept. */
  failed: boolean;
  /** Lookups of single CVEs that failed this scan; each is tried again later, the others go on. */
  skipped: number;
  /** The change feed could not be read; the weekly lookups still apply. */
  feedFailed: boolean;
  /** Identifiers still due after this scan's request budget. */
  pending: number;
}

function isDate(value: unknown): value is string {
  return typeof value === 'string' && DATE.test(value) && Number.isFinite(Date.parse(`${value}T00:00:00Z`));
}
function isCount(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && value <= MAX_COUNT;
}

/** Signals from a stored or served object, keeping only well-formed fields. */
function validSignals(value: unknown): Signals | undefined {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined;
  const raw = value as Record<string, unknown>;
  const signals: Signals = { public_exploits: isCount(raw.public_exploits) ? raw.public_exploits : 0 };
  if (isDate(raw.first_public_exploit)) signals.first_public_exploit = raw.first_public_exploit;
  if (isDate(raw.vulncheck_kev)) signals.vulncheck_kev = raw.vulncheck_kev;
  if (isDate(raw.cisa_kev)) signals.cisa_kev = raw.cisa_kev;
  if (typeof raw.nuclei_template === 'string' && TEMPLATE.test(raw.nuclei_template))
    signals.nuclei_template = raw.nuclei_template;
  if (isDate(raw.initial_access)) signals.initial_access = raw.initial_access;
  if (isCount(raw.hackerone_reports) && raw.hackerone_reports > 0)
    signals.hackerone_reports = raw.hackerone_reports;
  return signals;
}

/** Reads a stored cache, dropping anything malformed rather than failing the scan. */
export function readSecurityContextCache(value: string | undefined): SecurityContextCache {
  const cache: SecurityContextCache = {};
  if (!value) return cache;
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    return cache;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return cache;
  for (const [id, raw] of Object.entries(parsed as Record<string, unknown>)) {
    if (!CVE.test(id) || !raw || typeof raw !== 'object') continue;
    const entry = raw as {
      fetched?: unknown;
      signals?: unknown;
      due?: unknown;
      unlisted?: unknown;
      failures?: unknown;
      failed_at?: unknown;
    };
    if (typeof entry.fetched !== 'number' || !Number.isFinite(entry.fetched)) continue;
    const signals = validSignals(entry.signals);
    const failing =
      typeof entry.failures === 'number' &&
      Number.isSafeInteger(entry.failures) &&
      entry.failures > 0 &&
      entry.failures <= 1_000 &&
      typeof entry.failed_at === 'number' &&
      Number.isFinite(entry.failed_at);
    cache[id] = {
      fetched: entry.fetched,
      ...(signals ? { signals } : {}),
      ...(entry.due === true ? { due: true as const } : {}),
      ...(entry.unlisted === true ? { unlisted: true as const } : {}),
      ...(failing ? { failures: entry.failures as number, failed_at: entry.failed_at as number } : {}),
    };
  }
  return cache;
}

/** Reads the stored feed state; anything malformed starts it again. */
export function readFeedState(value: string | undefined): FeedState {
  try {
    const parsed = JSON.parse(value ?? '') as { etag?: unknown; seen?: unknown };
    const seen = Array.isArray(parsed.seen)
      ? parsed.seen
          .filter((id): id is string => typeof id === 'string' && id.length <= 300)
          .slice(0, MAX_SEEN)
      : [];
    return typeof parsed.etag === 'string' && parsed.etag.length <= 200 && seen.length
      ? { etag: parsed.etag, seen }
      : { seen };
  } catch {
    return { seen: [] };
  }
}

/**
 * The signals of one CVE record as the API serves it, or undefined when it is not one. `stated` is
 * whether the record names the known-exploited lists the CVE is on (an empty list included), so that
 * a missing VulnCheck date means "not on the list" rather than "not said".
 */
export function parseRecord(body: unknown, cve: string): { signals: Signals; stated: boolean } | undefined {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return undefined;
  const record = body as Record<string, unknown>;
  if (record.found !== true || typeof record.cve !== 'string' || record.cve.toUpperCase() !== cve)
    return undefined;
  const exploitation = record.exploitation;
  if (!exploitation || typeof exploitation !== 'object' || Array.isArray(exploitation)) return undefined;
  const e = exploitation as Record<string, unknown>;
  const template = e.nuclei_template as { url?: unknown } | null | undefined;
  const entries = Array.isArray(record.known_exploited_entries) ? record.known_exploited_entries : [];
  const listed = (list: string) =>
    entries
      .map((entry) => entry as { list?: unknown; added_date?: unknown })
      .find((entry) => entry?.list === list && isDate(entry.added_date))?.added_date as string | undefined;
  const signals = validSignals({
    public_exploits: e.public_exploit_count,
    first_public_exploit: e.public_exploit_first_date,
    vulncheck_kev: isDate(e.vulncheck_known_exploited_since)
      ? e.vulncheck_known_exploited_since
      : listed('vulncheck'),
    cisa_kev: listed('cisa'),
    nuclei_template: template && typeof template === 'object' ? template.url : undefined,
    initial_access: e.initial_access_since,
    hackerone_reports: e.hackerone_reports,
  })!;
  return {
    signals,
    stated: Array.isArray(e.known_exploited_by) && Array.isArray(record.known_exploited_entries),
  };
}

/** A failing CVE waits 1, 2, 4 … days after its last failure, at most a week. */
function backoff(entry: SecurityContextEntry): number {
  return Math.min(REFRESH_MS, DAY * 2 ** Math.min(10, (entry.failures ?? 1) - 1));
}

function isDue(entry: SecurityContextEntry | undefined, now: number): boolean {
  if (!entry) return true;
  if (entry.failures && entry.failed_at !== undefined && entry.failed_at <= now)
    return now - entry.failed_at >= backoff(entry);
  return entry.due === true || !(entry.fetched <= now) || now - entry.fetched >= REFRESH_MS;
}

/**
 * Reads the change feed (one request, 304 when nothing changed) and marks the cached CVEs it lists
 * since the last read as due. Then looks up the CVEs that are due, those the feed marked first,
 * within the scan's budget. A CVE whose lookup fails is tried again after a pause and the others go
 * on; the rate limit, a transport failure or three failures in a row end the lookups of this scan.
 * The returned cache holds the given CVEs and recently used ones.
 */
export async function refreshSecurityContext(
  identifiers: readonly string[],
  stored: SecurityContextCache,
  feed: FeedState,
  http: HttpClient,
  now: number,
): Promise<SecurityContextRefresh> {
  const wanted = [...new Set(identifiers.map((id) => id.toUpperCase()).filter((id) => CVE.test(id)))].slice(
    0,
    MAX_IDENTIFIERS,
  );
  const cache: SecurityContextCache = {};
  for (const id of wanted) if (stored[id]) cache[id] = { ...stored[id] };
  // Recently looked-up CVEs that no current finding needs, the most recent first, within the bound.
  const unused = Object.entries(stored)
    .filter(([id, entry]) => !(id in cache) && entry.fetched <= now && now - entry.fetched < KEEP_UNUSED_MS)
    .sort(([, a], [, b]) => b.fetched - a.fetched)
    .slice(0, Math.max(0, MAX_IDENTIFIERS - wanted.length));
  for (const [id, entry] of unused) cache[id] = { ...entry };

  let nextFeed = feed;
  let feedFailed = false;
  try {
    const response = await http(FEED, {
      maxBytes: 1_000_000,
      headers: { accept: 'application/json', ...(feed.etag ? { 'if-none-match': feed.etag } : {}) },
      allowedRedirectOrigins: [API],
    });
    if (response.status === 200) {
      const body = JSON.parse(response.body) as { items?: unknown };
      if (!Array.isArray(body.items)) throw new Error('SECURITYCONTEXT_FEED_SCHEMA');
      const seen = new Set(feed.seen);
      const ids: string[] = [];
      for (const raw of body.items.slice(0, MAX_SEEN)) {
        const item = raw as { id?: unknown; external_url?: unknown } | null;
        if (!item || typeof item.id !== 'string' || item.id.length > 300) continue;
        ids.push(item.id);
        const cve =
          typeof item.external_url === 'string'
            ? /^https:\/\/api\.securitycontext\.com\/v1\/cves\/(CVE-\d{4}-\d{4,19})$/i.exec(
                item.external_url,
              )?.[1]
            : undefined;
        // The first read only records what is there: every cached CVE is looked up on its own schedule.
        const entry = cve ? cache[cve.toUpperCase()] : undefined;
        if (entry && feed.seen.length && !seen.has(item.id)) entry.due = true;
      }
      const etag = response.headers.etag;
      // An empty answer says nothing: keep what was seen, or the next read would count as the first.
      if (ids.length)
        nextFeed = { ...(typeof etag === 'string' && etag.length <= 200 ? { etag } : {}), seen: ids };
    } else if (response.status !== 304) throw new Error('SECURITYCONTEXT_FEED_HTTP');
  } catch {
    feedFailed = true;
  }

  const due = wanted
    .filter((id) => isDue(cache[id], now))
    .sort(
      (a, b) =>
        Number(cache[b]?.due === true) - Number(cache[a]?.due === true) ||
        (cache[a]?.failures ?? 0) - (cache[b]?.failures ?? 0) ||
        (cache[a]?.fetched ?? -1) - (cache[b]?.fetched ?? -1) ||
        a.localeCompare(b),
    );
  let failed = false;
  let skipped = 0;
  let inRow = 0;
  for (const id of due.slice(0, MAX_REQUESTS)) {
    const old = cache[id];
    let response;
    try {
      response = await http(`${API}/v1/cves/${id}`, {
        maxBytes: 500_000,
        headers: { accept: 'application/json' },
        allowedRedirectOrigins: [API],
      });
    } catch {
      // No answer: the service or the network is down. A cancelled scan ends here too; the engine
      // checks for cancellation right after.
      failed = true;
      break;
    }
    if (response.status === 429) {
      failed = true;
      break;
    }
    let parsed: ReturnType<typeof parseRecord>;
    if (response.status === 200)
      try {
        parsed = parseRecord(JSON.parse(response.body), id);
      } catch {
        parsed = undefined;
      }
    if (response.status === 404) {
      // No record. One the dataset had before keeps what it said: a record that is gone for a while
      // (a rebuild) is no evidence that anything changed.
      cache[id] = { fetched: now, ...(old?.signals ? { signals: old.signals } : {}) };
      inRow = 0;
      continue;
    }
    if (!parsed) {
      skipped++;
      cache[id] = {
        ...(old ?? { fetched: 0 }),
        failures: (old?.failures ?? 0) + 1,
        failed_at: now,
      };
      delete cache[id].due;
      if (++inRow >= MAX_CONSECUTIVE_FAILURES) {
        failed = true;
        break;
      }
      continue;
    }
    inRow = 0;
    let { signals } = parsed;
    let unlisted = false;
    const listed = old?.signals?.vulncheck_kev;
    if (listed && !signals.vulncheck_kev) {
      if (!parsed.stated || !old.unlisted) {
        // Off the list only when the record says so twice in a row; until then the listing stands.
        signals = { ...signals, vulncheck_kev: listed };
        unlisted = parsed.stated;
      }
    }
    cache[id] = {
      fetched: now,
      signals,
      ...(unlisted ? { unlisted: true as const, due: true as const } : {}),
    };
  }
  const pending = wanted.filter((id) => isDue(cache[id], now)).length;
  return { cache, feed: nextFeed, failed, skipped, feedFailed, pending };
}

/**
 * Known-exploited evidence for the cached CVEs on VulnCheck's list, and a withdrawal for each
 * earlier entry whose CVE a later lookup found off the list. Matched to findings by CVE like a CISA
 * KEV entry. An entry that has not changed keeps its revision.
 */
export function knownExploitedEvidence(
  cache: SecurityContextCache,
  previous: readonly Evidence[],
  now: number,
): Evidence[] {
  const earlier = new Map(
    previous.filter((item) => item.source === 'securitycontext').map((item) => [item.id, item]),
  );
  const results: Evidence[] = [];
  for (const [cve, entry] of Object.entries(cache)) {
    const id = `securitycontext:${cve}`;
    const old = earlier.get(id);
    const since = entry.signals?.vulncheck_kev;
    if (since) {
      // A date ahead of the clock cannot order revisions: it counts as today.
      const listedAt = timestamp(Math.min(Date.parse(`${since}T00:00:00Z`), now));
      const evidence: Evidence = {
        id,
        source: 'securitycontext',
        kind: 'kev',
        title: `${cve} is on VulnCheck's known exploited vulnerabilities list`,
        url: `${SITE}/cve/${cve}`,
        description: `VulnCheck KEV lists ${cve} as exploited in the wild since ${since}, as read from SecurityContext. VulnCheck's list covers more CVEs than CISA's catalog, with its own evidence rules.`,
        aliases: [cve],
        severity: 'unknown',
        modified_at: listedAt,
        fetched_at: timestamp(now),
        published_at: listedAt,
        packages: [],
        exploited: true,
      };
      if (old && !old.withdrawn && old.published_at === evidence.published_at)
        evidence.modified_at = old.modified_at;
      // Listed again after a withdrawal: a newer revision than the withdrawal.
      else if (old) evidence.modified_at = timestamp(Math.max(now, Date.parse(old.modified_at) + 1));
      results.push(evidence);
    } else if (old && !old.withdrawn && entry.fetched > Date.parse(old.fetched_at)) {
      results.push({
        ...old,
        description: `${old.description} A later lookup found ${cve} no longer on the list.`,
        exploited: false,
        withdrawn: true,
        modified_at: timestamp(Math.max(now, Date.parse(old.modified_at) + 1)),
        fetched_at: timestamp(now),
      });
    }
  }
  return results;
}

/** How much a CVE's signals say; the finding shows its CVE that says the most. */
function weight(signals: Signals): number {
  return (
    (signals.vulncheck_kev || signals.cisa_kev ? 1_000_000 : 0) +
    (signals.initial_access ? 100_000 : 0) +
    (signals.nuclei_template ? 10_000 : 0) +
    Math.min(signals.public_exploits, 9_999)
  );
}
function empty(signals: Signals): boolean {
  return (
    !signals.public_exploits &&
    !signals.vulncheck_kev &&
    !signals.cisa_kev &&
    !signals.nuclei_template &&
    !signals.initial_access &&
    !signals.hackerone_reports
  );
}

/**
 * The finding with the exploit signals of the one of its CVEs that says the most, or without any.
 * Never part of its conclusion: the known-exploited evidence is what changes a finding.
 */
export function attachExploitSignals(
  assessment: Assessment,
  cache: SecurityContextCache,
  cves: readonly string[],
): Assessment {
  const { exploit_signals: _old, ...rest } = assessment;
  let best: ExploitSignals | undefined;
  for (const cve of cves) {
    const entry = cache[cve.toUpperCase()];
    if (!entry?.signals || empty(entry.signals)) continue;
    if (!best || weight(entry.signals) > weight(best))
      best = {
        cve: cve.toUpperCase(),
        ...entry.signals,
        checked: timestamp(entry.fetched).slice(0, 10),
      };
  }
  return best ? { ...rest, exploit_signals: best } : rest;
}
