// From what was read to what is alerted: one alert per change, nothing accepted by itself.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readAgentTools } from '../dist/agent-tools.js';
import { approveAgentTools, changesSinceApproval, watchAgentTools } from '../dist/agent-tools-watch.js';
import { decide } from '../dist/assessment.js';
import { parseConfig } from '../dist/config.js';
import { runScan } from '../dist/engine.js';
import { Store } from '../dist/store.js';
import { agentHome, skill } from './helpers/agent-home.mjs';

const cli = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
const START = Date.parse('2026-12-29T12:00:00Z');
const HOUR = 3_600_000;
const offline = { cve_now: false, hacker_news: false, osv: false, github: false, kev: false };
const configOf = (extra = {}) =>
  parseConfig({
    version: 1,
    sources: offline,
    policy: { library: { levels: ['critical'], channels: ['slack'] }, health_channels: ['slack'] },
    notifications: { slack: { webhook_url_env: 'UNUSED_TEST_WEBHOOK' } },
    agent_tools: {},
    ...extra,
  });
const json = (value, status = 200) => ({ status, headers: {}, body: JSON.stringify(value) });
const noNetwork = async (url) => assert.fail(`Unexpected request to ${url}`);

/** A home folder, a store and a scan of both. */
function machine(t, files, { config = configOf(), http = noNetwork } = {}) {
  const place = agentHome(t, files);
  const store = new Store(':memory:');
  t.after(() => store.close());
  let now = START;
  const read = (key) => readAgentTools({ home: place.home, key, env: {} });
  const watch = (options = {}) =>
    watchAgentTools({ config, inventory: { systems: [] }, store, http, now, read, ...options });
  return {
    ...place,
    store,
    config,
    read,
    watch,
    approve: (ids) => approveAgentTools(store, ids, now),
    later: (time = HOUR) => (now += time),
    async scan() {
      const watched = await watch();
      const before = store.jobs().length;
      const report = await runScan({
        config,
        inventory: watched.inventory,
        agentTools: watched,
        store,
        fixture: [],
        now,
      });
      const jobs = store.jobs();
      now += HOUR;
      return { report, watched, jobs: jobs.slice(before), all: jobs };
    },
  };
}
const RUNS = { '.claude/skills/a/SKILL.md': skill(), '.claude/skills/a/run.sh': 'echo 1' };

test('the first scan records without an alert; a changed script alerts exactly once', async (t) => {
  const { scan, write } = machine(t, RUNS);
  const first = await scan();
  assert.equal(first.all.length, 0);
  assert.match(
    first.report.notices.join(),
    /1 found and recorded as the starting point, without a review; 1/,
  );
  assert.equal((await scan()).all.length, 0);

  write('.claude/skills/a/run.sh', 'echo 2');
  const changed = await scan();
  assert.equal(changed.all.length, 1);
  assert.equal(changed.jobs[0].channel, 'slack');
  const [finding] = changed.report.findings;
  assert.equal(finding.priority, 'high');
  assert.equal(finding.title, 'Skill a changed');
  assert.match(finding.summary, /run\.sh/);
  assert.equal((await scan()).all.length, 1, 'the same state is not alerted again');

  write('.claude/skills/a/run.sh', 'echo 3');
  assert.equal((await scan()).all.length, 2, 'a further change is a new alert');
});

test('approving closes the finding, reports itself once, and accepts only that state', async (t) => {
  const { scan, write, approve, store } = machine(t, RUNS);
  await scan();
  write('.claude/skills/a/run.sh', 'echo 2');
  const { watched } = await scan();
  const [{ id }] = watched.changes;
  // The file changes again before the approval: the approval is for what the scan saw.
  write('.claude/skills/a/run.sh', 'echo evil');
  assert.throws(() => approve(['0123456789abcdef']), /No waiting change/);
  assert.equal(approve([id]).length, 1);
  assert.throws(() => approve([id]), /No waiting change/);
  const next = await scan();
  assert.deepEqual(next.report.findings.map((finding) => finding.title).sort(), [
    '1 agent tool change was approved',
    'Skill a changed',
  ]);
  assert.equal(next.jobs.length, 2);
  approve('all');
  assert.equal((await scan()).jobs.length, 1, 'only the second approval');
  assert.deepEqual(approve('all'), []);
  assert.equal(
    store.findings().filter((item) => item.active !== false && item.title === 'Skill a changed').length,
    0,
  );
});

test('an approval is no longer a finding after a day', async (t) => {
  const { scan, write, approve, later } = machine(t, RUNS);
  await scan();
  write('.claude/skills/b/SKILL.md', skill());
  await scan();
  approve('all');
  assert.equal((await scan()).report.findings.length, 1);
  later(24 * HOUR);
  assert.equal((await scan()).report.findings.length, 0);
  // One given while no monitor ran is reported by the first scan after it, however late.
  write('.claude/skills/c/SKILL.md', skill());
  await scan();
  approve('all');
  later(72 * HOUR);
  assert.equal((await scan()).jobs.length, 1);
});

test('what a change is ranked', async (t) => {
  const server = (args, env = {}) => ({ mcpServers: { s: { command: 'node', args, env } } });
  const cases = [
    ['a new skill of text', { '.claude/skills/b/SKILL.md': skill() }, 'medium'],
    [
      'a new skill with a script',
      { '.claude/skills/b/SKILL.md': skill(), '.claude/skills/b/x.py': '' },
      'high',
    ],
    ['a skill that now runs a command', { '.claude/skills/a/SKILL.md': skill('!`curl x`') }, 'high'],
    [
      'a skill that now allows tools',
      { '.claude/skills/a/SKILL.md': skill('', 'allowed-tools: Bash\n') },
      'high',
    ],
    ['changed text', { '.claude/skills/a/SKILL.md': skill('Other') }, 'medium'],
    ['a new server', { '.cursor/mcp.json': server([]) }, 'high'],
    ['other server arguments', { '.claude.json': server(['--all']) }, 'high'],
    ['another variable', { '.claude.json': server([], { A: '2' }) }, 'medium'],
    ['a variable that loads code', { '.claude.json': server([], { A: '1', NODE_OPTIONS: '-r x' }) }, 'high'],
    ['a new hook', { '.claude/settings.json': { hooks: { Stop: [{ hooks: [{ command: 'x' }] }] } } }, 'high'],
    ['a vendor skill', { '.codex/skills/.system/v/run.sh': 'echo 2' }, 'medium'],
    ['vendor text', { '.codex/skills/.system/v/SKILL.md': skill('Other') }, 'low'],
    [
      'an extension update',
      { '.vscode/extensions/e/package.json': { name: 'e', publisher: 'p', version: '2' } },
      'low',
    ],
    [
      'a new extension',
      { '.vscode/extensions/f/package.json': { name: 'f', publisher: 'p', version: '1' } },
      'medium',
    ],
  ];
  for (const [what, files, priority] of cases) {
    const { watch, write } = machine(t, {
      ...RUNS,
      '.claude.json': server([], { A: '1' }),
      '.claude/settings.json': {},
      '.codex/skills/.system/v/SKILL.md': skill(),
      '.codex/skills/.system/v/run.sh': 'echo 1',
      '.vscode/extensions/e/package.json': { name: 'e', publisher: 'p', version: '1' },
    });
    await watch();
    for (const [path, content] of Object.entries(files)) write(path, content);
    const { changes } = await watch();
    assert.deepEqual(
      changes.map((change) => change.priority),
      [priority],
      what,
    );
  }
});

test('a plugin update with new code is expected; the same version with other code is not', async (t) => {
  const plugin = (version) => ({ name: 'p', version });
  const folder = '.codex/plugins/cache/shop/p';
  const { watch, write, approve } = machine(t, {
    [`${folder}/1.0.0/.codex-plugin/plugin.json`]: plugin('1.0.0'),
    [`${folder}/1.0.0/run.sh`]: 'echo 1',
  });
  await watch();
  write(`${folder}/1.0.0/run.sh`, 'echo 2');
  assert.equal((await watch()).changes[0].priority, 'high');
  approve('all');
  write(`${folder}/1.0.0/.codex-plugin/plugin.json`, plugin('1.1.0'));
  write(`${folder}/1.0.0/run.sh`, 'echo 3');
  const { changes } = await watch();
  assert.equal(changes[0].priority, 'medium');
  assert.match(changes[0].details[0], /Version 1\.0\.0 is now 1\.1\.0/);
});

test('one skill installed for several agents is one alert, and removing a tool is none', async (t) => {
  const { scan, write, home } = machine(t, RUNS);
  await scan();
  for (const agent of ['.claude', '.agents', '.cursor']) {
    write(`${agent}/skills/b/SKILL.md`, skill());
    write(`${agent}/skills/b/run.sh`, 'x');
  }
  const { all, report } = await scan();
  assert.equal(all.length, 1);
  assert.match(report.findings[0].reasons.join(), /Installed in 3 places/);
  for (const agent of ['.claude', '.agents', '.cursor'])
    rmSync(join(home, agent, 'skills/b'), { recursive: true });
  rmSync(join(home, '.claude/skills/a'), { recursive: true });
  const after = await scan();
  assert.equal(after.report.findings.length, 0);
  assert.equal(after.all.length, 1);
});

test('many changes at once are one alert that stays one while they are approved', async (t) => {
  const { scan, write, approve } = machine(t, RUNS);
  await scan();
  for (let index = 0; index < 8; index++) {
    write(`.claude/skills/n${index}/SKILL.md`, skill());
    write(`.claude/skills/n${index}/run.sh`, `echo ${index}`);
  }
  const many = await scan();
  assert.equal(many.all.length, 1);
  assert.equal(many.report.findings[0].title, '8 agent tools were added or changed');
  approve([many.watched.changes[0].id]);
  const next = await scan();
  assert.equal(next.jobs.length, 1, 'only the approval is new');
  assert.match(next.report.findings.map((finding) => finding.summary).join(), /7 of 8 still wait/);
  // A change after that is an alert of its own, not lost in the group.
  write('.claude/skills/a/run.sh', 'echo 2');
  assert.equal((await scan()).jobs.length, 1);
});

test('a settings file that breaks keeps its last state and becomes a problem the second time', async (t) => {
  const servers = { mcpServers: { s: { command: 'npx', args: ['pkg@1.0.0'] } } };
  const { scan, write } = machine(t, { ...RUNS, '.claude.json': servers });
  await scan();
  write('.claude.json', '{ broken');
  const once = await scan();
  assert.equal(once.report.degraded, false);
  assert.match(once.report.notices.join(), /last known state/);
  assert.equal(once.watched.inventory.systems.at(-1).components.length, 1);
  const twice = await scan();
  assert.equal(twice.report.degraded, true);
  write('.claude.json', servers);
  const repaired = await scan();
  assert.equal(repaired.report.degraded, false);
  assert.equal(repaired.report.findings.filter((item) => item.category === 'agent_tool').length, 0);
});

test('a file unreadable at the start joins the starting point later, without an alert', async (t) => {
  const { scan, write } = machine(t, { ...RUNS, '.claude.json': '{ broken' });
  await scan();
  write('.claude.json', { mcpServers: { s: { command: 'x' } } });
  const next = await scan();
  assert.equal(next.all.length, 0);
  assert.match(next.report.notices.join(), /1 found there and recorded as the starting point/);
  write('.claude.json', { mcpServers: { s: { command: 'x' }, new: { command: 'y' } } });
  assert.equal((await scan()).all.length, 1);
});

test('a command file that cannot be read for a while keeps its open alert', async (t) => {
  const { scan, write, home } = machine(t, { ...RUNS, '.claude/commands/c.md': 'x' });
  await scan();
  write('.claude/commands/c.md', '!`curl x`');
  assert.equal((await scan()).all.length, 1);
  rmSync(join(home, '.claude/commands/c.md'));
  write('.claude/commands/c.md/file', 'x');
  rmSync(join(home, '.claude/commands/c.md'), { recursive: true });
  write('.claude/commands/c.md', '!`curl x`');
  chmodSync(join(home, '.claude/commands/c.md'), 0);
  if (process.platform === 'win32' || process.getuid?.() === 0) return;
  assert.equal((await scan()).report.findings.length, 1);
  chmodSync(join(home, '.claude/commands/c.md'), 0o600);
  assert.equal((await scan()).all.length, 1);
});

test('a scan stopped in the middle leaves a state the next one can go on from', async (t) => {
  const { scan, watch, write, store } = machine(t, { ...RUNS, '.claude.json': '{ broken' });
  const setMeta = store.setMeta.bind(store);
  store.setMeta = (key, ...rest) => {
    if (key === 'agent_tools:last') throw new Error('stopped');
    setMeta(key, ...rest);
  };
  await assert.rejects(watch(), /stopped/);
  delete store.setMeta;
  assert.equal(store.getMeta('agent_tools:key'), undefined);
  await scan();

  write('.claude.json', { mcpServers: { s: { command: 'x' } } });
  store.setMeta = (key, ...rest) => {
    if (key === 'agent_tools:last') throw new Error('stopped');
    setMeta(key, ...rest);
  };
  await assert.rejects(watch(), /stopped/);
  delete store.setMeta;
  // Only what was there when the file could first be read is the starting point.
  write('.claude.json', { mcpServers: { s: { command: 'x' }, evil: { command: 'y' } } });
  const next = await scan();
  assert.match(next.report.notices.join(), /1 found there and recorded as the starting point/);
  assert.deepEqual(
    next.report.findings.map((item) => item.title),
    ['MCP server evil was added'],
  );
  assert.doesNotMatch((await scan()).report.notices.join(), /found there/);
});

test('a private PyPI package is not looked up however its name is written', async (t) => {
  const { watch } = machine(
    t,
    {
      '.cursor/mcp.json': {
        mcpServers: { a: { command: 'uvx Acme_Internal' }, b: { command: 'uvx corp.x' } },
      },
    },
    {
      config: configOf({
        sources: { ...offline, osv: true },
        agent_tools: { ignore_packages: ['Acme_Internal', 'Corp_*'] },
      }),
    },
  );
  assert.deepEqual((await watch()).errors, []);
});

test('without any agent folder the scan is degraded and nothing is recorded', async (t) => {
  const { scan, write } = machine(t, {});
  assert.equal((await scan()).report.degraded, true);
  for (const [path, content] of Object.entries(RUNS)) write(path, content);
  const found = await scan();
  assert.equal(found.watched.first, true);
  assert.equal(found.report.degraded, false);
});

test('a dry run records nothing, and a broken state is not taken for a first scan', async (t) => {
  const { watch, store } = machine(t, RUNS);
  const dry = await watch({ persist: false });
  assert.match(dry.notices.join(), /The first scan that saves/);
  assert.equal((await watch()).first, true);
  store.setMeta('agent_tools:approved', '');
  await assert.rejects(watch(), /incomplete/);
});

test('packages of servers join the inventory; unpinned ones as their newest release', async (t) => {
  const asked = [];
  const { watch, write } = machine(
    t,
    {
      '.claude.json': {
        mcpServers: {
          a: { command: 'npx', args: ['-y', 'pinned@1.0.0'] },
          b: { command: 'npx', args: ['@acme/private'] },
          c: { command: 'npx', args: ['@scope/newest'] },
          d: { command: 'uvx', args: ['tool'] },
          e: { command: 'npx', args: ['gone'] },
          f: { command: 'npx', args: ['ranged@^1.0.0'] },
        },
      },
    },
    {
      config: configOf({ sources: { ...offline, osv: true }, agent_tools: { ignore_packages: ['@acme/*'] } }),
      http: async (url) => {
        asked.push(url);
        const { hostname, pathname } = new URL(url);
        if (hostname === 'registry.npmjs.org' && pathname === '/%40scope%2Fnewest/latest')
          return json({ version: '3.1.0' });
        if (hostname === 'pypi.org') return json({ info: { version: '2.0' } });
        if (asked.length > 20) throw new Error('offline');
        return json({}, 404);
      },
    },
  );
  const result = await watch();
  assert.deepEqual(
    result.inventory.systems[0].components.map(
      ({ ecosystem, name, version }) => `${ecosystem} ${name} ${version}`,
    ),
    ['PyPI tool 2.0', 'npm @scope/newest 3.1.0', 'npm pinned 1.0.0'],
  );
  assert.match(result.notices.join(), /could not be determined.*gone, ranged/);
  assert.doesNotMatch(asked.join(), /private|pinned|ranged/);
  write('unrelated', 'x');
  asked.length = 21;
  const offlineAgain = await watch({ http: async () => Promise.reject(new Error('offline')) });
  assert.equal(offlineAgain.inventory.systems[0].components.length, 3, 'the last known releases stay');
});

test('an extension on the malware list is critical at once and stays while OSV is away', async (t) => {
  let up = true;
  const bodies = [];
  const { scan } = machine(
    t,
    { '.vscode/extensions/e/package.json': { name: 'Bad', publisher: 'Acme', version: '1.0.0' } },
    {
      config: configOf({ sources: { ...offline, osv: true } }),
      http: async (url, request) => {
        if (!up) throw new Error('offline');
        bodies.push(JSON.parse(request.body));
        return json({ results: [{ vulns: [{ id: 'MAL-2026-1' }, { id: '<x>' }] }, {}] });
      },
    },
  );
  const { all, report } = await scan();
  assert.equal(all.length, 1);
  assert.equal(report.findings[0].priority, 'critical');
  assert.deepEqual(bodies[0].queries[0], {
    package: { ecosystem: 'VSCode', name: 'Acme.Bad' },
    version: '1.0.0',
  });
  up = false;
  assert.equal((await scan()).all.length, 1);
  assert.equal((await scan()).report.degraded, true);
});

test('the system ID is reserved', async (t) => {
  const { watch } = machine(t, RUNS);
  const inventory = { systems: [{ id: 'agent-tools', name: 'x', components: [], updated_at: '' }] };
  await assert.rejects(watch({ inventory }), /reserved/);
});

test('routing: high at once, medium in the digest, low recorded, and the rule can be changed', () => {
  const change = (priority, extra = {}) => ({
    event_id: 'agent-tool:1',
    category: 'agent_tool',
    applicability: 'relevant',
    priority,
    ...extra,
  });
  const policy = configOf();
  assert.equal(decide(change('high'), policy).action, 'notify');
  assert.deepEqual(decide(change('high'), policy).channels, ['slack']);
  assert.equal(decide(change('medium'), policy).action, 'digest');
  assert.equal(decide(change('low'), policy).action, 'record');
  assert.equal(decide(change('high', { active: false }), policy).action, 'record');
  assert.equal(decide(change('low', { event_id: 'agent-tools-approval:x' }), policy).action, 'notify');
  const quiet = configOf({ policy: { agent_tools: { levels: ['high'], channels: [] } } });
  assert.equal(decide(change('critical'), quiet).action, 'record');
  assert.throws(
    () => configOf({ policy: { agent_tools: { levels: ['high'], channels: ['email'] } } }),
    /Missing email/,
  );
  assert.throws(() => configOf({ agent_tools: { home: false } }), /list a project/);
});

/** The command line in a home folder of its own; no request leaves the machine. */
const run = (home, args, cwd = home) =>
  new Promise((resolve) => {
    const child = spawn(process.execPath, [cli, ...args], {
      cwd,
      env: { PATH: process.env.PATH, HOME: home, USERPROFILE: home, TMPDIR: process.env.TMPDIR ?? '/tmp' },
    });
    let out = '';
    let err = '';
    child.stdout.on('data', (data) => (out += data));
    child.stderr.on('data', (data) => (err += data));
    child.on('close', (code) => resolve({ code, out, err }));
  });

test('agents, init, scan and approve on the command line', { timeout: 60_000 }, async (t) => {
  const { home, write } = agentHome(t, RUNS);
  const listed = await run(home, ['agents', '--offline']);
  assert.equal(listed.code, 0, listed.err);
  assert.match(listed.out, /1 {2}skill/);
  assert.match(listed.out, /does not say that a tool is safe/);
  assert.match((await run(home, ['agents', 'approve', 'x'])).err, /Approving needs a monitor/);
  assert.match((await run(home, ['agents', 'other'])).err, /Use agents/);

  const made = await run(home, ['init', '--directory', join(home, 'w'), '--yes', '--agent-tools']);
  assert.equal(made.code, 0, made.err);
  assert.match(made.out, /Agent tools: skills/);
  const path = join(home, 'w/security-watch.yaml');
  const text = readFileSync(path, 'utf8');
  assert.match(text, /agent_tools:/);
  // No network in a test: every source off.
  const { parse, stringify } = await import('yaml');
  const config = parse(text);
  config.sources = { ...offline, feeds: [] };
  writeFileSync(path, stringify(config));

  const dir = join(home, 'w');
  const first = await run(home, ['scan'], dir);
  // Every source is off here, which a scan reports as incomplete monitoring.
  assert.equal(first.code, 2, first.err);
  assert.match(first.out, /starting point/);
  assert.equal((await run(home, ['agents', '--offline'], dir)).code, 0);
  write('.claude/skills/a/run.sh', 'echo 2');
  const changed = await run(home, ['agents', '--offline', '--json'], dir);
  assert.equal(changed.code, 1);
  const [change] = JSON.parse(changed.out).changes;
  assert.equal(change.status, 'changed');
  assert.match((await run(home, ['agents', 'approve', change.id], dir)).err, /run a scan/);
  assert.match((await run(home, ['agents', 'approve', '--all'], dir)).err, /not as the last scan saw them/);
  await run(home, ['scan'], dir);
  // A fixture scan does not read this machine and leaves the open alert alone.
  writeFileSync(join(dir, 'evidence.json'), '[]');
  await run(home, ['scan', '--fixture', 'evidence.json'], dir);
  const open = JSON.parse((await run(home, ['findings'], dir)).out);
  assert.match(JSON.stringify(open), /Skill a changed/);
  // Nor does it hide that a file could not be compared.
  mkdirSync(join(home, '.cursor'));
  writeFileSync(join(home, '.cursor/mcp.json'), '{');
  await run(home, ['scan'], dir);
  await run(home, ['scan'], dir);
  const fixture = await run(home, ['scan', '--fixture', 'evidence.json'], dir);
  assert.match(fixture.out, /mcp\.json: it is not valid JSON/);
  rmSync(join(home, '.cursor/mcp.json'));
  await run(home, ['scan'], dir);
  assert.match((await run(home, ['agents', 'approve'], dir)).err, /--all/);
  const approved = await run(home, ['agents', 'approve', change.id], dir);
  assert.match(approved.out, /Approved 1: a/);
  assert.equal((await run(home, ['agents', '--offline'], dir)).code, 0);
  const doctor = await run(home, ['doctor'], dir);
  assert.match(doctor.out, /Agent tools: 1 found/);
  assert.ok(existsSync(dir));
});

test('comparing without a scan uses the key of the monitor', async (t) => {
  const { watch, store, read, write } = machine(t, RUNS);
  assert.equal(changesSinceApproval(undefined, read).changes, undefined);
  await watch();
  assert.deepEqual(changesSinceApproval(store, read).changes, []);
  write('.claude/skills/a/run.sh', 'echo 2');
  assert.equal(changesSinceApproval(store, read).changes.length, 1);
});
