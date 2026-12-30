import { randomBytes } from 'node:crypto';
import { homedir, hostname } from 'node:os';
import {
  type AgentTool,
  type AgentToolPackage,
  type AgentToolsReading,
  packageLabel,
  readAgentTools,
} from './agent-tools.js';
import type { Store } from './store.js';
import type { Assessment, Component, Config, HttpClient, Inventory, Severity, System } from './types.js';
import { hash, severityRank, singleLine, timestamp } from './util.js';

/**
 * Compares the agent tools on this machine with what was approved, and turns the differences into
 * findings. State lives in the monitor's database; digests are keyed with a random key kept there.
 */

/** The system the packages started by MCP servers are watched under. Reserved while the watch is on. */
export const AGENT_TOOLS_SYSTEM = 'agent-tools';
const KEYS = {
  key: 'agent_tools:key',
  approved: 'agent_tools:approved',
  /** Sources the starting point could not include because they were unreadable. */
  missing: 'agent_tools:missing',
  /** What joined the starting point later, until a finished scan has said so. */
  joined: 'agent_tools:joined',
  /** What the last scan saw, by change identifier: approving accepts exactly this. */
  last: 'agent_tools:last',
  pending: 'agent_tools:pending',
  approvals: 'agent_tools:approvals',
  failures: 'agent_tools:failures',
  resolved: 'agent_tools:resolved',
  malicious: 'agent_tools:malicious',
  system: 'agent_tools:system',
} as const;
/** More changes than this seen by one scan are one alert. */
const BATCH = 5;
const APPROVAL_SHOWN_MS = 24 * 3_600_000;
const EXTENSION_ECOSYSTEMS = ['VSCode', 'VSCode:https://open-vsx.org'] as const;

/** What is kept of an approved item: enough to say what changed, nothing of its content. */
type Approved = Pick<AgentTool, 'digest' | 'version' | 'files' | 'scripts' | 'runs' | 'settings' | 'hosts'>;
type ApprovedList = Record<string, Approved>;
interface Pending {
  batch: string;
}
type PendingState = {
  changes: Record<string, Pending>;
  batches: Record<string, { size: number; priority: Severity }>;
};

export interface AgentToolChange {
  /** Identifies this exact state of the item: a further change has another identifier. */
  id: string;
  status: 'new' | 'changed';
  priority: Severity;
  kind: AgentTool['kind'];
  name: string;
  /** Every place with the same item in the same state. */
  paths: string[];
  /** Keys of those places in the approved list. */
  keys: string[];
  version?: string;
  details: string[];
}

export interface AgentToolsResult {
  inventory: Inventory;
  findings: Assessment[];
  errors: { source: string; message: string }[];
  notices: string[];
  tools: AgentTool[];
  changes: AgentToolChange[];
  /** Whether this scan recorded the starting point. */
  first: boolean;
}

function parsed<T>(store: Store, key: string): T | undefined {
  const text = store.getMeta(key);
  return text ? (JSON.parse(text) as T) : undefined;
}
const kindLabel: Record<AgentTool['kind'], string> = {
  skill: 'Skill',
  command: 'Command',
  agent: 'Sub-agent',
  plugin: 'Plugin',
  mcp_server: 'MCP server',
  settings: 'Agent settings',
  extension: 'Editor extension',
};
const list = (items: readonly string[], max = 4): string =>
  `${items.slice(0, max).join(', ')}${items.length > max ? ` and ${items.length - max} more` : ''}`;
const kept = ({ digest, version, files, scripts, runs, settings, hosts }: AgentTool): Approved => ({
  digest,
  ...(version ? { version } : {}),
  files,
  scripts,
  runs,
  settings,
  hosts,
});

function differences(before: Record<string, string>, after: Record<string, string>) {
  return {
    added: Object.keys(after).filter((name) => !Object.hasOwn(before, name)),
    changed: Object.keys(after).filter((name) => Object.hasOwn(before, name) && before[name] !== after[name]),
    removed: Object.keys(before).filter((name) => !Object.hasOwn(after, name)),
  };
}

/** How a changed or new item is ranked and described; undefined when nothing differs. */
export function compareTool(
  tool: AgentTool,
  before: Approved | undefined,
): { priority: Severity; details: string[] } | undefined {
  const details: string[] = [];
  let priority: Severity;
  if (!before) {
    const runs = Object.keys(tool.runs);
    if (runs.length) details.push(`Starts or allows: ${list(runs)}`);
    if (tool.scripts.length) details.push(`Files that can run: ${list(tool.scripts)}`);
    const unpinned = tool.packages.filter((item) => !item.version).map(packageLabel);
    if (unpinned.length) details.push(`Not pinned, runs the newest release each time: ${list(unpinned)}`);
    if (tool.hosts.length) details.push(`Hosts named in its files: ${list(tool.hosts, 6)}`);
    priority = runs.length || tool.scripts.length ? 'high' : 'medium';
  } else {
    if (before.digest === tool.digest) return undefined;
    const updated = Boolean(before.version && tool.version && before.version !== tool.version);
    if (updated) details.push(`Version ${before.version} is now ${tool.version}`);
    const runs = differences(before.runs, tool.runs);
    const files = differences(before.files, tool.files);
    const settings = differences(before.settings, tool.settings);
    const scripts = [...files.added, ...files.changed].filter((name) => tool.scripts.includes(name));
    const newlyRunnable = tool.scripts.filter(
      (name) => !before.scripts.includes(name) && !scripts.includes(name),
    );
    const texts = [...files.added, ...files.changed].filter((name) => !scripts.includes(name));
    const hosts = tool.hosts.filter((host) => !before.hosts.includes(host));
    if (runs.added.length) details.push(`Now also starts or allows: ${list(runs.added)}`);
    if (runs.changed.length) details.push(`Changed: ${list(runs.changed)}`);
    if (scripts.length) details.push(`Files that can run, new or changed: ${list(scripts)}`);
    if (newlyRunnable.length) details.push(`Files that can now run: ${list(newlyRunnable)}`);
    if (hosts.length) details.push(`New hosts named in its files: ${list(hosts, 6)}`);
    if (texts.length) details.push(`Other files new or changed: ${list(texts)}`);
    if (settings.added.length || settings.changed.length)
      details.push(`Settings new or changed: ${list([...settings.added, ...settings.changed])}`);
    const removed = [...runs.removed, ...files.removed, ...settings.removed];
    if (removed.length) details.push(`Removed: ${list(removed)}`);
    // An update normally changes code; the same version with other code does not happen by itself.
    priority =
      runs.added.length || (!updated && (runs.changed.length || scripts.length || newlyRunnable.length))
        ? 'high'
        : 'medium';
  }
  if (tool.kind === 'extension') priority = before ? 'low' : 'medium';
  // Only for an update that starts nothing more: a place meant for the vendor is no proof of origin.
  else if (
    tool.managed &&
    before &&
    !Object.keys(tool.runs).some((name) => !Object.hasOwn(before.runs, name))
  ) {
    details.push("Kept up to date by the agent's vendor, so it is ranked one level lower");
    priority = priority === 'high' ? 'medium' : 'low';
  }
  return { priority, details };
}

export function changesSince(
  tools: readonly AgentTool[],
  approved: Readonly<ApprovedList>,
): AgentToolChange[] {
  const changes = new Map<string, AgentToolChange>();
  for (const tool of tools) {
    const before = Object.hasOwn(approved, tool.key) ? approved[tool.key] : undefined;
    const compared = compareTool(tool, before);
    if (!compared) continue;
    // The same skill installed for several agents, changed in the same way, is one change.
    const id = hash([tool.kind, tool.name, tool.digest, before?.digest ?? null]).slice(0, 16);
    const same = changes.get(id);
    if (same) {
      same.paths.push(tool.path);
      same.keys.push(tool.key);
      if (severityRank[compared.priority] > severityRank[same.priority])
        Object.assign(same, { priority: compared.priority, details: compared.details });
      continue;
    }
    changes.set(id, {
      id,
      status: before ? 'changed' : 'new',
      kind: tool.kind,
      name: tool.name,
      paths: [tool.path],
      keys: [tool.key],
      ...(tool.version ? { version: tool.version } : {}),
      ...compared,
    });
  }
  return [...changes.values()].sort(
    (a, b) => severityRank[b.priority] - severityRank[a.priority] || a.name.localeCompare(b.name),
  );
}

function finding(
  event: string,
  priority: Severity,
  title: string,
  summary: string,
  now: number,
  extra: Partial<Assessment> = {},
): Assessment {
  return {
    id: hash([event, AGENT_TOOLS_SYSTEM, null]),
    event_id: event,
    system_id: AGENT_TOOLS_SYSTEM,
    category: 'agent_tool',
    applicability: 'relevant',
    source_severity: priority,
    priority,
    title,
    summary,
    reasons: [],
    evidence_ids: [],
    urls: [],
    exploited: false,
    updated_at: timestamp(now),
    ...extra,
  };
}
const location = (component: string, path?: string): Pick<Assessment, 'location'> => ({
  location: {
    system: systemName(),
    component,
    ...(path ? { component_note: path } : {}),
  },
});
const systemName = () => `Agent tools on ${singleLine(hostname(), 80) || 'this machine'}`;
const changeTitle = (change: AgentToolChange) =>
  `${kindLabel[change.kind]} ${change.name} ${change.status === 'new' ? 'was added' : 'changed'}`;

function changeFindings(
  changes: readonly AgentToolChange[],
  state: PendingState,
  now: number,
): { findings: Assessment[]; state: PendingState } {
  // Changes first seen together stay one alert while they are approved one by one.
  const fresh = changes.filter((change) => !Object.hasOwn(state.changes, change.id));
  const next: PendingState = { changes: {}, batches: {} };
  const batch = fresh.length ? hash(fresh.map((change) => change.id).sort()).slice(0, 16) : '';
  const worst = (items: readonly AgentToolChange[]) =>
    items.reduce<Severity>(
      (top, item) => (severityRank[item.priority] > severityRank[top] ? item.priority : top),
      'low',
    );
  for (const change of changes) {
    const known = state.changes[change.id];
    next.changes[change.id] = known ?? { batch };
    const name = known?.batch ?? batch;
    next.batches[name] ??= state.batches[name] ?? { size: fresh.length, priority: worst(fresh) };
  }
  const findings: Assessment[] = [];
  for (const [name, { size, priority }] of Object.entries(next.batches)) {
    const members = changes.filter((change) => next.changes[change.id]!.batch === name);
    if (size > BATCH) {
      findings.push(
        finding(
          `agent-tools:${name}`,
          priority,
          `${size} agent tools were added or changed`,
          `${members.length} of ${size} still wait for approval. If you did not install or update them yourself, look before you use the agent again.`,
          now,
          {
            reasons: members.map((change) => `[${change.priority}] ${changeTitle(change)} (${change.id})`),
            fix: 'review with security-watch agents, then security-watch agents approve ID or --all',
            ...location(`${size} agent tools`),
          },
        ),
      );
      continue;
    }
    for (const change of members)
      findings.push(
        finding(
          `agent-tool:${change.id}`,
          change.priority,
          changeTitle(change),
          `${change.status === 'new' ? 'It is not on the approved list.' : 'It differs from what was approved.'} ${change.details.join('. ')}.`,
          now,
          {
            reasons: [
              ...change.details,
              ...(change.paths.length > 1
                ? [`Installed in ${change.paths.length} places: ${list(change.paths)}`]
                : []),
            ],
            fix: `review it, then security-watch agents approve ${change.id}; if you do not know it, remove it`,
            ...location(
              `${kindLabel[change.kind]} ${change.name}${change.version ? ` ${change.version}` : ''}`,
              change.paths[0],
            ),
          },
        ),
      );
  }
  return { findings, state: next };
}

const matches = (patterns: readonly string[], name: string) =>
  patterns.some((pattern) =>
    pattern.endsWith('*') ? name.startsWith(pattern.slice(0, -1)) : pattern === name,
  );

/** The release an unpinned package would run now, from the registry the runner itself asks. */
async function newestRelease(item: AgentToolPackage, http: HttpClient): Promise<string | undefined> {
  if (item.unresolved) return undefined;
  const url =
    item.ecosystem === 'npm'
      ? `https://registry.npmjs.org/${encodeURIComponent(item.name)}/${encodeURIComponent(item.tag ?? 'latest')}`
      : `https://pypi.org/pypi/${encodeURIComponent(item.name)}/json`;
  const response = await http(url, {
    headers: { accept: 'application/json' },
    maxBytes: 32 * 1024 * 1024,
    timeoutMs: 20_000,
  });
  if (response.status !== 200) return undefined;
  const body = JSON.parse(response.body) as { version?: unknown; info?: { version?: unknown } };
  const version = item.ecosystem === 'npm' ? body.version : body.info?.version;
  return typeof version === 'string' && version.length <= 100 ? version : undefined;
}

/** The packages MCP servers and hooks start, as components of one system. */
export async function toolPackages(
  tools: readonly AgentTool[],
  options: { http?: HttpClient; ignore?: readonly string[]; resolved?: Record<string, string> },
): Promise<{ components: Component[]; resolved: Record<string, string>; notices: string[] }> {
  const wanted = new Map<string, { item: AgentToolPackage; users: Set<string> }>();
  for (const tool of tools)
    for (const item of tool.packages) {
      // PyPI treats Acme_Tool and acme-tool as one name, and so must the list of names never sent.
      const ignored = (options.ignore ?? []).map((pattern) =>
        item.ecosystem === 'PyPI' ? pattern.toLowerCase().replace(/[-_.]+/g, '-') : pattern,
      );
      if (matches(ignored, item.name)) continue;
      const key = `${item.ecosystem}:${packageLabel(item)}${item.unresolved ? ':range' : ''}`;
      if (!wanted.has(key)) wanted.set(key, { item, users: new Set() });
      wanted.get(key)!.users.add(`${kindLabel[tool.kind]} ${tool.name} in ${tool.path}`);
    }
  const components = new Map<string, Component>();
  const resolved: Record<string, string> = {};
  const unknown: string[] = [];
  await Promise.all(
    [...wanted].map(async ([key, { item, users }]) => {
      let version = item.version;
      if (!version) {
        try {
          version = options.http ? await newestRelease(item, options.http) : undefined;
        } catch (error) {
          if ((error as Error).name === 'AbortError') throw error;
        }
        version ??= options.resolved?.[key];
        if (!version) {
          unknown.push(packageLabel(item));
          return;
        }
        resolved[key] = version;
      }
      const id = `tool:${item.ecosystem}:${item.name}${item.version ? `@${item.version}` : item.tag ? `@${item.tag}` : ''}`;
      components.set(id, {
        id,
        ecosystem: item.ecosystem,
        name: item.name,
        version,
        note: singleLine(
          `${item.version ? '' : 'not pinned, newest release; '}started by ${list([...users], 3)}`,
          300,
        ),
      });
    }),
  );
  return {
    components: [...components.values()].sort((a, b) => (a.id < b.id ? -1 : 1)),
    resolved,
    notices: unknown.length
      ? [
          `Agent tools: the version these packages run could not be determined, so they were not checked: ${list(unknown.sort(), 8)}. Pin an exact version to have them checked.`,
        ]
      : [],
  };
}

export interface MaliciousExtension {
  name: string;
  version?: string;
  advisory: string;
}
/** Editor extensions listed as malware in OSV. Sends extension identifiers and versions only. */
export async function maliciousExtensions(
  tools: readonly AgentTool[],
  http: HttpClient,
): Promise<MaliciousExtension[]> {
  const extensions = new Map<string, AgentTool>();
  for (const tool of tools)
    if (tool.kind === 'extension' && tool.version) extensions.set(`${tool.name}@${tool.version}`, tool);
  const queries = [...extensions.values()].flatMap((tool) =>
    EXTENSION_ECOSYSTEMS.map((ecosystem) => ({ tool, ecosystem })),
  );
  const found = new Map<string, MaliciousExtension>();
  for (let start = 0; start < queries.length; start += 500) {
    const part = queries.slice(start, start + 500);
    const response = await http('https://api.osv.dev/v1/querybatch', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        queries: part.map(({ tool, ecosystem }) => ({
          package: { ecosystem, name: tool.name },
          version: tool.version,
        })),
      }),
    });
    if (response.status !== 200) throw new Error(`OSV returned HTTP ${response.status}`);
    const { results } = JSON.parse(response.body) as { results?: { vulns?: { id?: unknown }[] }[] };
    if (!Array.isArray(results) || results.length !== part.length)
      throw new Error('OSV answered with an unexpected number of results');
    results.forEach((result, index) => {
      const { tool } = part[index]!;
      for (const { id } of result?.vulns ?? [])
        if (typeof id === 'string' && /^MAL-[\w-]{1,40}$/.test(id))
          found.set(`${tool.name}@${tool.version}:${id}`, {
            name: tool.name,
            ...(tool.version ? { version: tool.version } : {}),
            advisory: id,
          });
    });
  }
  return [...found.values()];
}

function maliciousFinding(item: MaliciousExtension, tools: readonly AgentTool[], now: number): Assessment {
  const label = `${item.name}${item.version ? ` ${item.version}` : ''}`;
  const place = tools.find((tool) => tool.kind === 'extension' && tool.name === item.name);
  return finding(
    `agent-tool-malware:${item.name}@${item.version ?? ''}:${item.advisory}`,
    'critical',
    `Editor extension ${label} is listed as malware`,
    `${item.advisory} lists this exact version as malicious. Remove it, then treat the credentials on this machine as stolen: updating the extension alone may leave what it installed.`,
    now,
    {
      urls: [`https://osv.dev/vulnerability/${item.advisory}`],
      ...location(`Editor extension ${label}`, place?.path),
    },
  );
}

interface Approval {
  id: string;
  at: string;
  /** When a scan first reported it. Until then it is kept however old it is. */
  reported?: string;
  count: number;
  names: string[];
}
const recentApprovals = (store: Store, now: number): Approval[] =>
  (parsed<Approval[]>(store, KEYS.approvals) ?? []).filter(
    (approval) => !approval.reported || now - Date.parse(approval.reported) < APPROVAL_SHOWN_MS,
  );

/** Adds the packages of agent tools to an inventory. The caller's inventory is not changed. */
function withSystem(inventory: Inventory, components: Component[], now: number): Inventory {
  if (inventory.systems.some((system) => system.id === AGENT_TOOLS_SYSTEM))
    throw new Error(
      `The system ID ${AGENT_TOOLS_SYSTEM} is reserved while agent_tools is configured; rename that system.`,
    );
  const system: System = {
    id: AGENT_TOOLS_SYSTEM,
    name: systemName(),
    environment: 'workstation',
    exposure: 'unknown',
    criticality: 'unknown',
    updated_at: timestamp(now),
    components,
    products: [],
    keywords: [],
  };
  return { ...inventory, systems: [...inventory.systems, system] };
}
/** The inventory with the agent tools the last scan saw, for commands that read saved findings. */
export function withSavedAgentTools(inventory: Inventory, store: Store, now = Date.now()): Inventory {
  const components = parsed<Component[]>(store, KEYS.system);
  return components ? withSystem(inventory, components, now) : inventory;
}

export function readConfigured(config: NonNullable<Config['agent_tools']>, key: string): AgentToolsReading {
  return readAgentTools({ ...(config.home ? { home: homedir() } : {}), projects: config.projects, key });
}

/**
 * Reads the agent tools for one scan. With `persist` false (a dry run) nothing is recorded: neither
 * the starting point nor what was seen.
 */
export async function watchAgentTools(options: {
  config: Config;
  inventory: Inventory;
  store: Store;
  http: HttpClient;
  now?: number;
  persist?: boolean;
  signal?: AbortSignal;
  /** Replaces reading this machine, for tests. */
  read?: (key: string) => AgentToolsReading;
}): Promise<AgentToolsResult> {
  const { config, store } = options;
  const settings = config.agent_tools;
  if (!settings) throw new Error('agent_tools is not configured');
  const now = options.now ?? Date.now();
  const save = (key: string, value: unknown) => {
    if (options.persist !== false)
      store.setMeta(key, typeof value === 'string' ? value : JSON.stringify(value), now);
  };
  const http: HttpClient = (url, request) =>
    options.http(url, { ...request, ...(options.signal ? { signal: options.signal } : {}) });
  const errors: AgentToolsResult['errors'] = [];
  const notices: string[] = [];

  let key = store.getMeta(KEYS.key);
  const approved = parsed<ApprovedList>(store, KEYS.approved);
  // An approved list without its key, or the reverse, was not written by this application.
  if (Boolean(approved) !== Boolean(key))
    throw new Error('The agent tools state in the database is incomplete');
  key ??= randomBytes(32).toString('hex');
  const reading = options.read ? options.read(key) : readConfigured(settings, key);
  notices.push(...reading.notices);
  const failures = parsed<Record<string, number>>(store, KEYS.failures) ?? {};
  const failing: Record<string, number> = {};
  const failed = (source: string, message: string, first: string) => {
    failing[source] = (failures[source] ?? 0) + 1;
    // One failed reading is often a file caught while it is being written.
    if (failing[source] > 1) errors.push({ source: 'agent-tools', message });
    else notices.push(`Agent tools: ${first}`);
  };
  if (!reading.roots)
    errors.push({
      source: 'agent-tools',
      message:
        'No agent folder was found (~/.claude, ~/.codex, ~/.cursor, ~/.agents, ~/.vscode), so nothing is watched. In a container the home folder has to be mounted; otherwise run the monitor on the machine itself.',
    });
  const last = parsed<AgentTool[]>(store, KEYS.last) ?? [];
  const seen = new Set(reading.tools.map((tool) => tool.key));
  const tools = [...reading.tools];
  for (const { source, message } of reading.unreadable) {
    failed(
      source,
      `${message} What it configures is not compared.`,
      `${message} Its last known state is used.`,
    );
    tools.push(
      ...last.filter(
        (tool) =>
          !seen.has(tool.key) &&
          (tool.source === source || tool.path === source || tool.path.startsWith(`${source}/`)),
      ),
    );
  }

  const first = approved === undefined;
  // What could not be read when the starting point was recorded joins it once it can be.
  const missing = parsed<string[]>(store, KEYS.missing) ?? [];
  const unreadable = reading.unreadable.map((item) => item.source);
  const late = missing.filter((source) => !unreadable.includes(source));
  if (approved && late.length) {
    const joining = tools.filter(
      (tool) =>
        !Object.hasOwn(approved, tool.key) &&
        late.some(
          (source) => tool.source === source || tool.path === source || tool.path.startsWith(`${source}/`),
        ),
    );
    for (const tool of joining) approved[tool.key] = kept(tool);
    const joined = [...(parsed<string[]>(store, KEYS.joined) ?? [])];
    if (joining.length)
      joined.push(
        `Agent tools: ${late.join(', ')} can be read now; ${joining.length} found there and recorded as the starting point, without a review.`,
      );
    // Both at once, before anything can stop this scan: what is added from now on is a change.
    if (options.persist !== false)
      store.atomically(() => {
        const current = parsed<ApprovedList>(store, KEYS.approved) ?? {};
        for (const tool of joining) current[tool.key] = kept(tool);
        save(KEYS.approved, current);
        save(
          KEYS.missing,
          missing.filter((source) => unreadable.includes(source)),
        );
        save(KEYS.joined, joined);
      });
    else notices.push(...joined);
  }
  const changes = first ? [] : changesSince(tools, approved);
  notices.push(...(options.persist === false ? [] : (parsed<string[]>(store, KEYS.joined) ?? [])));
  const pending = parsed<PendingState>(store, KEYS.pending) ?? { changes: {}, batches: {} };
  const compared = changeFindings(changes, pending, now);
  const findings = compared.findings;
  if (first) {
    const starting = tools.filter((tool) => Object.keys(tool.runs).length || tool.scripts.length);
    notices.push(
      options.persist === false
        ? `Agent tools: ${tools.length} found. The first scan that saves will record them as the starting point.`
        : `Agent tools: ${tools.length} found and recorded as the starting point, without a review; ${starting.length} of them run commands or contain scripts. Look through them with security-watch agents. Changes are reported from now on.`,
    );
  }

  const installed = new Set(tools.map((tool) => `${tool.name}@${tool.version ?? ''}`));
  let malicious = (parsed<MaliciousExtension[]>(store, KEYS.malicious) ?? []).filter((item) =>
    installed.has(`${item.name}@${item.version ?? ''}`),
  );
  if (config.sources.osv)
    try {
      malicious = await maliciousExtensions(tools, http);
    } catch (error) {
      if (options.signal?.aborted) throw error;
      const message = 'OSV could not be asked about editor extensions.';
      failed('osv:extensions', message, message);
    }
  findings.push(...malicious.map((item) => maliciousFinding(item, tools, now)));

  const approvals = recentApprovals(store, now);
  for (const { id, at, count, names } of approvals)
    findings.push(
      finding(
        `agent-tools-approval:${id}`,
        'low',
        `${count} agent tool change${count === 1 ? ' was' : 's were'} approved`,
        `Approved at ${at}: ${list(names)}. If nobody on your side did this, something else on this machine did.`,
        now,
        location('Approved agent tools'),
      ),
    );

  const packages = await toolPackages(tools, {
    ...(config.sources.osv || config.sources.cve_now ? { http } : {}),
    ignore: settings.ignore_packages,
    resolved: parsed<Record<string, string>>(store, KEYS.resolved) ?? {},
  });
  notices.push(...packages.notices);
  const inventory = withSystem(options.inventory, packages.components, now);

  if (first && !reading.roots) return { inventory, findings, errors, notices, tools, changes, first };
  const secret = key;
  // In one step: a monitor stopped in the middle would otherwise leave a state that fits nothing.
  const record = () => {
    save(KEYS.key, secret);
    save(KEYS.joined, []);
    if (first) save(KEYS.approved, Object.fromEntries(tools.map((tool) => [tool.key, kept(tool)])));
    save(KEYS.missing, first ? unreadable : missing.filter((source) => unreadable.includes(source)));
    // Read again: an approval given while this scan ran is for the next one.
    const reported = new Set(approvals.map((item) => item.id));
    if (reported.size)
      save(
        KEYS.approvals,
        recentApprovals(store, now).map((item) =>
          reported.has(item.id) && !item.reported ? { ...item, reported: timestamp(now) } : item,
        ),
      );
    save(KEYS.last, tools);
    save(KEYS.pending, compared.state);
    save(KEYS.failures, failing);
    save(KEYS.resolved, packages.resolved);
    save(KEYS.malicious, malicious);
    save(KEYS.system, packages.components);
  };
  if (options.persist !== false) store.atomically(record);
  return { inventory, findings, errors, notices, tools, changes, first };
}

/** Accepts changes exactly as the last scan saw them. */
export function approveAgentTools(
  store: Store,
  ids: readonly string[] | 'all',
  now = Date.now(),
  /** What waits right now. With it, `all` is refused when that is not what the last scan saw. */
  current?: readonly AgentToolChange[],
): AgentToolChange[] {
  // Two approvals at once must not undo one another.
  return store.atomically(() => approve(store, ids, now, current));
}
function approve(
  store: Store,
  ids: readonly string[] | 'all',
  now: number,
  current: readonly AgentToolChange[] | undefined,
): AgentToolChange[] {
  const approved = parsed<ApprovedList>(store, KEYS.approved);
  const tools = parsed<AgentTool[]>(store, KEYS.last);
  if (!approved || !tools)
    throw new Error('Nothing is recorded yet: run scan or start once with agent_tools configured.');
  const changes = changesSince(tools, approved);
  const names = (items: readonly AgentToolChange[]) =>
    items
      .map((change) => change.id)
      .sort()
      .join();
  if (ids === 'all' && current && names(current) !== names(changes))
    throw new Error(
      'The agent tools are not as the last scan saw them, so --all would accept something else than what is listed. Run scan, or wait for the next one, and look again.',
    );
  const accepted = ids === 'all' ? changes : changes.filter((change) => ids.includes(change.id));
  if (ids !== 'all')
    for (const id of ids)
      if (!accepted.some((change) => change.id === id))
        throw new Error(
          `No waiting change ${singleLine(id, 80)}. It may have changed again since: run a scan, then security-watch agents.`,
        );
  if (!accepted.length) return [];
  const byKey = new Map(tools.map((tool) => [tool.key, tool]));
  for (const change of accepted) for (const key of change.keys) approved[key] = kept(byKey.get(key)!);
  store.setMeta(KEYS.approved, JSON.stringify(approved), now);
  const approval: Approval = {
    id: randomBytes(8).toString('hex'),
    at: timestamp(now),
    count: accepted.length,
    names: accepted.slice(0, 20).map((change) => `${kindLabel[change.kind]} ${change.name}`),
  };
  store.setMeta(
    KEYS.approvals,
    JSON.stringify([...recentApprovals(store, now), approval].slice(-1_000)),
    now,
  );
  return accepted;
}

/** Reads the machine now and compares it with the approved list, when a monitor has one. */
export function changesSinceApproval(
  store: Store | undefined,
  read: (key: string) => AgentToolsReading,
): { reading: AgentToolsReading; changes?: AgentToolChange[] } {
  const approved = store && parsed<ApprovedList>(store, KEYS.approved);
  const key = store?.getMeta(KEYS.key);
  // Without a monitor nothing is compared, so any key will do.
  const reading = read(approved && key ? key : randomBytes(32).toString('hex'));
  return { reading, ...(approved && key ? { changes: changesSince(reading.tools, approved) } : {}) };
}

/** The list as a person reads it. */
export function formatAgentTools(report: {
  tools: readonly AgentTool[];
  changes?: readonly AgentToolChange[];
  problems: readonly string[];
  notices: readonly string[];
  checked: string;
}): string {
  const lines: string[] = [];
  const { tools, changes } = report;
  const counts = new Map<string, number>();
  for (const tool of tools) {
    const label = `${kindLabel[tool.kind].toLowerCase()}${tool.managed ? ' (vendor-managed)' : ''}`;
    counts.set(label, (counts.get(label) ?? 0) + 1);
  }
  lines.push(
    `Agent tools on this machine: ${tools.length}`,
    ...[...counts].map(([label, count]) => `  ${String(count).padStart(4)}  ${label}`),
  );
  if (report.problems.length)
    lines.push('', 'Known problems:', ...report.problems.map((line) => `  ${line}`));
  if (changes)
    lines.push(
      '',
      changes.length
        ? `Waiting for approval (${changes.length}):`
        : 'Nothing changed since the last approval.',
      ...changes
        .slice(0, 50)
        .flatMap((change) => [
          `  ${change.id}  [${change.priority}] ${changeTitle(change)}`,
          `      ${list(change.paths, 3)}`,
          ...change.details.map((detail) => `      ${detail}`),
        ]),
      ...(changes.length > 50 ? [`  … ${changes.length - 50} more; --json has all of them.`] : []),
    );
  const starting = tools.filter((tool) => Object.keys(tool.runs).length);
  if (starting.length) {
    lines.push('', 'What they start or may run without asking:');
    const shown = new Map<string, string[]>();
    for (const tool of starting) {
      const text = `${kindLabel[tool.kind]} ${tool.name}: ${list(Object.keys(tool.runs), 6)}`;
      shown.set(text, [...(shown.get(text) ?? []), tool.path]);
    }
    for (const [text, paths] of [...shown].slice(0, 60)) lines.push(`  ${text}`, `      ${list(paths, 2)}`);
    if (shown.size > 60) lines.push(`  … ${shown.size - 60} more; --json has all of them.`);
  }
  const unpinned = [
    ...new Set(tools.flatMap((tool) => tool.packages.filter((item) => !item.version).map(packageLabel))),
  ];
  if (unpinned.length)
    lines.push('', `Not pinned, so the newest release runs each time: ${list(unpinned, 10)}`);
  if (report.notices.length) lines.push('', 'Notes:', ...report.notices.map((notice) => `- ${notice}`));
  lines.push(
    '',
    report.checked,
    'This list says what is there and what changed. It does not say that a tool is safe.',
  );
  return lines.join('\n');
}
