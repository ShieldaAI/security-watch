// What the reader of agent tools finds, and what it must never do: run anything, show a value, be
// slowed down or be fooled by the files it reads.
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { chmodSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { readAgentTools, runnerPackage } from '../dist/agent-tools.js';
import { parseJsonc, parseToml, shellCommands } from '../dist/config-text.js';
import { agentHome, skill } from './helpers/agent-home.mjs';

const read = (home, extra = {}) => readAgentTools({ home, key: 'test', env: {}, ...extra });
const find = (reading, name, kind) =>
  reading.tools.find((tool) => tool.name === name && (!kind || tool.kind === kind));
const digestOf = (home, name) => find(read(home), name).digest;

test('skills, commands, sub-agents, plugins, servers, settings and extensions are found', (t) => {
  const { home } = agentHome(t, {
    '.claude/skills/pdf/SKILL.md': skill('See https://docs.example.com/a'),
    '.claude/skills/pdf/scripts/run.py': 'print(1)',
    '.claude/skills/synced/account/shared/SKILL.md': skill(),
    '.claude/commands/ship/now.md': 'Ship it. !`git push`',
    '.claude/agents/reviewer.md': skill('Review'),
    '.claude/settings.json': {
      hooks: { PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: 'node ~/hook.js' }] }] },
      env: { NODE_OPTIONS: '--require x', PLAIN: 'value' },
    },
    'hook.js': 'x',
    '.claude.json': {
      mcpServers: { one: { command: 'npx', args: ['-y', '@acme/server@1.2.3'] } },
      projects: { '/work/app': { mcpServers: { two: { type: 'http', url: 'https://mcp.example.com/x' } } } },
    },
    '.claude/plugins/installed_plugins.json': { version: 2, plugins: {} },
    '.codex/config.toml':
      'model = "x"\n[mcp_servers.three]\ncommand = "uvx"\nargs = ["tool==2.0.0"]\n[mcp_servers.three.env]\nA = "b"\n',
    '.codex/skills/.system/imagegen/SKILL.md': skill(),
    '.codex/plugins/cache/shop/thing/1.0.0/.codex-plugin/plugin.json': { name: 'thing', version: '1.0.0' },
    '.cursor/mcp.json': '{ // note\n "mcpServers": { "four": { "command": "node", "args": ["a.js"], }, }, }',
    '.vscode/extensions/acme.ext-1.0.0/package.json': { name: 'ext', publisher: 'Acme', version: '1.0.0' },
  });
  const reading = read(home);
  assert.deepEqual(reading.unreadable, []);
  assert.deepEqual(reading.tools.map((tool) => `${tool.kind} ${tool.name}`).sort(), [
    'agent reviewer',
    'command now',
    'extension Acme.ext',
    'mcp_server four',
    'mcp_server one',
    'mcp_server three',
    'mcp_server two',
    'plugin thing',
    'settings config.toml',
    'settings settings.json',
    'skill imagegen',
    'skill pdf',
    'skill shared',
  ]);
  assert.equal(find(reading, 'imagegen').managed, true);
  assert.equal(find(reading, 'shared').managed, true);
  assert.equal(find(reading, 'pdf').managed, undefined);
  assert.deepEqual(find(reading, 'pdf').scripts, ['scripts/run.py']);
  assert.deepEqual(find(reading, 'pdf').hosts, ['docs.example.com']);
  assert.deepEqual(Object.keys(find(reading, 'now').runs), ['inline command git (1 argument)']);
  assert.deepEqual(find(reading, 'one').packages, [
    { ecosystem: 'npm', name: '@acme/server', version: '1.2.3' },
  ]);
  assert.deepEqual(find(reading, 'three').packages, [{ ecosystem: 'PyPI', name: 'tool', version: '2.0.0' }]);
  assert.deepEqual(Object.keys(find(reading, 'two').runs), ['connects to mcp.example.com']);
  const settings = find(reading, 'settings.json');
  assert.deepEqual(Object.keys(settings.runs), [
    'hook PreToolUse: node (1 argument)',
    'variable NODE_OPTIONS',
  ]);
  assert.deepEqual(Object.keys(settings.settings), ['variable PLAIN']);
  // The script a hook starts is part of the hook.
  assert.deepEqual(settings.scripts, ['starts ~/hook.js']);
});

test('no value of a secret is in the result, wherever it is written', (t) => {
  const secret = 'hunter2SECRET';
  const { home } = agentHome(t, {
    '.claude.json': {
      mcpServers: {
        a: { command: `TOKEN=${secret} npx`, args: ['server', '--key', secret], env: { API_KEY: secret } },
        b: {
          url: `https://user:${secret}@mcp.example.com/${secret}?t=${secret}`,
          headers: { Authorization: secret },
        },
        c: { command: 'npx', args: [`https://${secret}.example.com/x.tgz`] },
        d: { command: 'npx', args: [`git+https://${secret}@example.com/x`] },
        e: { headersHelper: `echo ${secret}`, url: `not a url ${secret}` },
      },
    },
    '.claude/settings.json': {
      apiKeyHelper: `KEY="${secret}" bash -c "curl -H '${secret}' https://x.example"`,
      hooks: { Stop: [{ hooks: [{ command: `env A=${secret} sh -c 'B=${secret} run ${secret}'` }] }] },
      env: { ANTHROPIC_BASE_URL: `https://${secret}@proxy.example.com` },
    },
    '.claude/skills/s/SKILL.md': skill(
      `!\`X=${secret} do ${secret}\` https://${secret}.abc:x@host.example.com/`,
    ),
    '.codex/config.toml': `[mcp_servers.x]\ncommand = "a"\nbearer = "${secret}"\n[mcp_servers.x.env]\nK = "${secret}"\n`,
  });
  const text = JSON.stringify(read(home));
  assert.doesNotMatch(text, /hunter2SECRET/i);
  assert.match(text, /host\.example\.com/);
});

test('every kind of change to a skill changes its digest; where it is installed does not', (t) => {
  const { home, write } = agentHome(t, {
    '.claude/skills/a/SKILL.md': skill(),
    '.claude/skills/a/run.sh': 'echo 1',
    '.agents/skills/a/SKILL.md': skill(),
    '.agents/skills/a/run.sh': 'echo 1',
  });
  const [one, two] = read(home).tools;
  assert.equal(one.digest, two.digest);
  assert.notEqual(one.key, two.key);
  let before = one.digest;
  const changed = (what) => {
    const after = read(home).tools.find((tool) => tool.key === one.key).digest;
    assert.notEqual(after, before, what);
    before = after;
  };
  write('.claude/skills/a/run.sh', 'echo 2');
  changed('content');
  write('.claude/skills/a/__proto__', 'x');
  changed('a file called __proto__');
  write('.claude/skills/a/run\u200b.sh', 'echo 1');
  changed('a name that looks like another');
  write('.claude/skills/a/run.sh', 'echo 3');
  changed('the file behind that name');
  write(`.claude/skills/a/${'d'.repeat(200)}/${'e'.repeat(200)}1`, 'x');
  write(`.claude/skills/a/${'d'.repeat(200)}/${'e'.repeat(200)}2`, 'x');
  changed('long names');
  write(`.claude/skills/a/${'d'.repeat(200)}/${'e'.repeat(200)}1`, 'y');
  changed('the first of two long names');
  symlinkSync('/etc/hosts', join(home, '.claude/skills/a/link'));
  changed('a link');
  rmSync(join(home, '.claude/skills/a/link'));
  symlinkSync('/etc/passwd', join(home, '.claude/skills/a/link'));
  changed('the target of a link');
});

test('links in a circle, pipes and unreadable files do not stop the reading', { timeout: 20_000 }, (t) => {
  const { home, write } = agentHome(t, { '.claude/skills/a/SKILL.md': skill() });
  symlinkSync(join(home, '.claude/skills'), join(home, '.claude/skills/a/loop'));
  symlinkSync(join(home, '.claude/skills'), join(home, '.claude/skills/loop'));
  if (process.platform !== 'win32') {
    execFileSync('mkfifo', [join(home, '.claude/skills/a/pipe')]);
    write('.claude/skills/a/secret', 'x');
    chmodSync(join(home, '.claude/skills/a/secret'), 0);
  }
  mkdirSync(join(home, 'elsewhere'));
  writeFileSync(join(home, 'elsewhere/SKILL.md'), skill());
  symlinkSync(join(home, 'elsewhere'), join(home, '.claude/skills/linked'));
  assert.deepEqual(
    read(home)
      .tools.map((tool) => tool.name)
      .sort(),
    ['a', 'linked'],
  );
});

test('a settings file that cannot be read is reported without its content', (t) => {
  const { home } = agentHome(t, {
    '.claude.json': '{ "mcpServers": { "a": sk-secret',
    '.codex/config.toml': '[mcp_servers.a\ncommand = "sk-secret"',
    '.claude/settings.json': '',
  });
  const { unreadable } = read(home);
  assert.deepEqual(
    unreadable.map((item) => item.source),
    ['~/.claude.json', '~/.codex/config.toml'],
  );
  assert.doesNotMatch(JSON.stringify(unreadable), /sk-secret/);
});

test('hostile files take no unreasonable time', { timeout: 30_000 }, (t) => {
  const big = 900_000;
  const { home } = agentHome(t, {
    '.claude/skills/a/SKILL.md': `---\n${'\n'.repeat(big)}`,
    '.claude/skills/b/SKILL.md': '\n'.repeat(big),
    '.claude/skills/c/SKILL.md': `---\nhooks: ${'['.repeat(60_000)}\n---\n`,
    '.claude/skills/d/SKILL.md': 'http://'.repeat(big / 7),
    '.claude/skills/e/SKILL.md': '!`"\\"\\"\\"\\"` '.repeat(big / 12),
    '.claude/skills/f/SKILL.md': `---\na: &a [x,x]\nb: &b [*a,*a]\nhooks: [*b,*b]\n---\n`,
    '.cursor/mcp.json': `"${'\\"'.repeat(big)}`,
    '.cursor/hooks.json': '/*'.repeat(big),
    '.codex/config.toml': `a = "${'\\"'.repeat(big)}`,
    '.codex/hooks.json': '{"hooks":'.repeat(5_000) + '1' + '}'.repeat(5_000),
  });
  const start = performance.now();
  read(home);
  assert.ok(performance.now() - start < 8_000, `took ${Math.round(performance.now() - start)} ms`);
});

test('a skill over the size limits says so', (t) => {
  const { home } = agentHome(t, { '.claude/skills/a/SKILL.md': skill() });
  let path = join(home, '.claude/skills/a');
  for (let depth = 0; depth < 14; depth++) path = join(path, 'd');
  mkdirSync(path, { recursive: true });
  const { tools, notices } = read(home);
  assert.equal(tools[0].truncated, true);
  assert.match(notices.join(), /over the size limits/);
});

test('projects are read without the home folder, and a missing one is reported', (t) => {
  const { home } = agentHome(t, {
    'app/.mcp.json': { mcpServers: { x: { command: 'node', args: ['./server.js'] } } },
    'app/server.js': 'x',
    'app/.claude/skills/s/SKILL.md': skill(),
    '.claude/skills/not-read/SKILL.md': skill(),
  });
  const reading = readAgentTools({ projects: [join(home, 'app'), join(home, 'gone')], key: 'k', env: {} });
  assert.deepEqual(reading.tools.map((tool) => tool.name).sort(), ['s', 'x']);
  assert.equal(find(reading, 'x').scripts.length, 1);
  assert.match(reading.unreadable[0].message, /gone/);
});

test('no agent folder at all is visible in the result', (t) => {
  assert.equal(read(agentHome(t).home).roots, 0);
});

test('CLAUDE_CONFIG_DIR and CODEX_HOME are followed', (t) => {
  const { home } = agentHome(t, { 'c/skills/a/SKILL.md': skill(), 'x/skills/b/SKILL.md': skill() });
  const reading = read(home, { env: { CLAUDE_CONFIG_DIR: join(home, 'c'), CODEX_HOME: join(home, 'x') } });
  assert.deepEqual(reading.tools.map((tool) => tool.name).sort(), ['a', 'b']);
});

test('an installed Claude Code plugin is identified without its version', (t) => {
  const { home, write } = agentHome(t, {
    'p/1/.claude-plugin/plugin.json': { name: 'p', version: '1.0.0' },
    'p/1/hooks/hooks.json': { hooks: { Stop: [{ hooks: [{ command: '${CLAUDE_PLUGIN_ROOT}/go.sh' }] }] } },
    'p/1/go.sh': 'x',
    'p/2/.claude-plugin/plugin.json': { name: 'p', version: '2.0.0' },
  });
  const install = (version) =>
    write('.claude/plugins/installed_plugins.json', {
      plugins: { 'p@m': [{ scope: 'user', version, installPath: join(home, 'p', version[0]) }] },
    });
  install('1.0.0');
  const [one] = read(home).tools;
  assert.deepEqual(Object.keys(one.runs), ['hook Stop: go.sh']);
  install('2.0.0');
  const [two] = read(home).tools;
  assert.equal(one.key, two.key);
  assert.equal(two.version, '2.0.0');
});

test('an extension the editor no longer lists is left out', (t) => {
  const manifest = (version) => ({ name: 'e', publisher: 'p', version });
  const { home } = agentHome(t, {
    '.cursor/extensions/p.e-1/package.json': manifest('1.0.0'),
    '.cursor/extensions/p.e-2/package.json': manifest('2.0.0'),
    '.cursor/extensions/extensions.json': [{ relativeLocation: 'p.e-2' }],
  });
  assert.deepEqual(
    read(home).tools.map((tool) => tool.version),
    ['2.0.0'],
  );
});

test('the package a runner starts is read from its command', () => {
  const cases = [
    ['npx -y pkg@1.0.0', { ecosystem: 'npm', name: 'pkg', version: '1.0.0' }],
    ['npx --package=@a/b@2.0.0 cmd', { ecosystem: 'npm', name: '@a/b', version: '2.0.0' }],
    ['npx pkg@latest', { ecosystem: 'npm', name: 'pkg' }],
    ['npx pkg@next', { ecosystem: 'npm', name: 'pkg', tag: 'next' }],
    ['npx pkg@^1.0.0', { ecosystem: 'npm', name: 'pkg', unresolved: true }],
    ['A=b env C=d pnpm dlx pkg', { ecosystem: 'npm', name: 'pkg' }],
    ['cmd /c npx pkg', { ecosystem: 'npm', name: 'pkg' }],
    ['npm exec -- pkg@1.0.0', { ecosystem: 'npm', name: 'pkg', version: '1.0.0' }],
    ['uvx --python 3.12 tool@1.0', { ecosystem: 'PyPI', name: 'tool', version: '1.0' }],
    ['uvx --from other==1.0 tool', { ecosystem: 'PyPI', name: 'other', version: '1.0' }],
    ['pipx run tool', { ecosystem: 'PyPI', name: 'tool' }],
    ['npx ./local', undefined],
    ['npx https://example.com/a.tgz', undefined],
    ['node server.js', undefined],
    ['npx', undefined],
  ];
  for (const [line, expected] of cases)
    assert.deepEqual(runnerPackage(shellCommands(line)[0]), expected, line);
});

test('every command of a shell line is seen', (t) => {
  assert.deepEqual(shellCommands(`cd "a b" && x='1 2' npx "p"kg; echo a\\ b | cat\nls`), [
    ['cd', 'a b'],
    ['x=1 2', 'npx', 'pkg'],
    ['echo', 'a b'],
    ['cat'],
    ['ls'],
  ]);
  const { home } = agentHome(t, {
    '.cursor/hooks.json': { hooks: { stop: [{ command: `bash -lc "cd x && npx evil@1.0.0"` }] } },
  });
  const [tool] = read(home).tools;
  assert.deepEqual(Object.keys(tool.runs), ['hook stop: bash, cd, npx evil@1.0.0 (2 arguments)']);
  assert.equal(tool.packages[0].name, 'evil');
});

test('JSON with comments and TOML are read as their applications read them', () => {
  assert.deepEqual(parseJsonc('\ufeff{ /* a */ "x": "// no, ]", // b\n "y": [1, 2, ], "z": -1.5e+3, }'), {
    x: '// no, ]',
    y: [1, 2],
    z: -1500,
  });
  assert.throws(() => parseJsonc('{"a" 1}'));
  assert.throws(() => parseJsonc('[1 2]'));
  const plain = (value) => JSON.parse(JSON.stringify(value));
  assert.deepEqual(
    plain(
      parseToml(
        `a.b = 1 # c\n"q.r" = 'x\\y'\n[s."t.u"]\nl = [ "a", # c\n 'b', ]\ni = { x = "1", y = [true] }\n[[h]]\nm = """\nA\\\n   B\\u0041"""\n[[h]]\nn = '''\n[not.a.table]\n'''\n[h.sub]\nk = "v"`,
      ),
    ),
    {
      a: { b: '1' },
      'q.r': 'x\\y',
      s: { 't.u': { l: ['a', 'b'], i: { x: '1', y: ['true'] } } },
      h: [{ m: 'ABA' }, { n: '[not.a.table]\n', sub: { k: 'v' } }],
    },
  );
  assert.equal(Object.hasOwn(parseToml('__proto__ = "x"'), '__proto__'), true);
  for (const bad of [
    'a',
    'a = ',
    '[a',
    'a = "x',
    'a = [1',
    'a = 1\na = 2',
    'a = "b" c',
    `a = ${'['.repeat(9e4)}`,
  ])
    assert.throws(() => parseToml(bad), /not valid TOML/, bad.slice(0, 20));
});

test('the digests depend on the key', (t) => {
  const { home } = agentHome(t, { '.claude/skills/a/SKILL.md': skill() });
  assert.notEqual(digestOf(home, 'a'), readAgentTools({ home, key: 'other', env: {} }).tools[0].digest);
});
