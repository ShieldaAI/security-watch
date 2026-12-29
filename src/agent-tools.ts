import { createHash, createHmac } from 'node:crypto';
import {
  closeSync,
  type Dirent,
  openSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  readSync,
  realpathSync,
  statSync,
} from 'node:fs';
import { basename, extname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { valid as validVersion } from 'semver';
import { valid as validPython } from '@renovatebot/pep440';
import { parse as parseYaml } from 'yaml';
import { notTooDeep, parseJsonc, parseToml, shellCommands, table } from './config-text.js';
import { type Ecosystem, normalizePackageName } from './ecosystems.js';
import { singleLine } from './util.js';

/**
 * What AI coding agents on this machine can load: skills, commands, sub-agents, plugins, MCP servers,
 * settings that run commands, and editor extensions. Files are read, never run, and nothing here uses
 * the network. Contents and secrets do not leave this module: it returns keyed digests, and labels
 * made only of parts that are safe to show (a program, a package, a host, the name of a variable).
 */

export type AgentToolKind =
  'skill' | 'command' | 'agent' | 'plugin' | 'mcp_server' | 'settings' | 'extension';

export interface AgentToolPackage {
  ecosystem: Extract<Ecosystem, 'npm' | 'PyPI'>;
  name: string;
  /** The exact version the configuration names. Without one, whatever is newest runs. */
  version?: string;
  /** A dist-tag such as `next`, when the configuration names one. */
  tag?: string;
  /** A range or another form this application does not resolve. */
  unresolved?: boolean;
}

export interface AgentTool {
  /** Where it is installed: stays the same when its content or version changes. */
  key: string;
  kind: AgentToolKind;
  name: string;
  /** The place to look, with the home folder written as `~`. */
  path: string;
  /** The settings file or folder it was read from. */
  source: string;
  /** Kept up to date by the vendor of the agent, not by the user. */
  managed?: boolean;
  version?: string;
  /** Digest per file, by path inside the item; a link is recorded by its target and not followed. */
  files: Record<string, string>;
  /** Files that can be run. */
  scripts: string[];
  /** What it starts by itself or lets the agent run without asking: a label and a digest of the full value. */
  runs: Record<string, string>;
  /** Names of environment variables and headers, with a digest of each value. */
  settings: Record<string, string>;
  /** Internet hosts named in its text files. */
  hosts: string[];
  packages: AgentToolPackage[];
  /** Starts a package that could not be told from its command, so it is not checked. */
  unclear?: boolean;
  /** Over the file limits: the rest was not compared. */
  truncated?: boolean;
  /** Digest of everything above except where it is installed. */
  digest: string;
}

export interface AgentToolsReading {
  tools: AgentTool[];
  /** Settings files that exist and could not be read. */
  unreadable: { source: string; message: string }[];
  notices: string[];
  /** Agent folders found at all: none means the home folder is not visible, as in a container. */
  roots: number;
}

export interface AgentToolsOptions {
  /** The home folder, or undefined to read only the projects. */
  home?: string;
  projects?: readonly string[];
  /** Key for the digests. Digests are comparable only between readings with the same key. */
  key: string;
  env?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
}

const MAX_TOOLS = 2_000;
const MAX_FILES = 10_000;
const MAX_BYTES = 64 * 1024 * 1024;
const MAX_CONFIG_BYTES = 32 * 1024 * 1024;
const MAX_TEXT_BYTES = 1024 * 1024;
const MAX_DEPTH = 12;
/** Registry packages looked up for one item. */
const MAX_PACKAGES = 100;
const MORE = 'and more';
/** Commands read word by word, and files looked up for them, in one item. */
const MAX_COMMANDS = 300;
const MAX_LOOKUPS = 2_000;
const SCRIPT =
  /\.(?:sh|bash|zsh|fish|py|js|mjs|cjs|ts|mts|cts|rb|pl|php|lua|ps1|psm1|bat|cmd|applescript|scpt|exe|dll|so|dylib|node|jar|wasm|pyc)$/i;
const TEXT = /\.(?:md|mdc|txt|json|jsonc|ya?ml|toml|sh|bash|zsh|py|js|mjs|cjs|ts|rb|ps1|html?)$|^[^.]+$/i;
/** What Git itself keeps in a repository; anything else in there was put there by somebody. */
const GIT_FILES =
  /^(?:[A-Z_]*HEAD|index|logs|objects|refs|packed-refs|info|description|branches|COMMIT_EDITMSG|MERGE_\w+|lfs|worktrees|gc\.\w+|shallow|rr-cache|.*\.lock)$/;
/**
 * Programs named in a label wherever they stand in a shell line. Any other word may be part of a
 * comment, a here-document or a badly quoted token, and is not shown.
 */
const KNOWN_PROGRAM = new Set(
  'node npx npm pnpm pnpx yarn bun bunx deno python python3 uv uvx pip pip3 pipx ruby perl php java go cargo rustc dotnet sh bash zsh dash fish pwsh powershell cmd osascript open curl wget nc ncat ssh scp rsync git gh glab docker podman kubectl helm terraform aws gcloud az make cat tee cp mv rm ln chmod chown mkdir touch echo printf sed awk grep rg find xargs jq yq tar zip unzip base64 openssl eval source export cd test true false sleep kill pkill launchctl crontab systemctl security defaults say afplay notify-send eslint prettier tsc biome ruff black mypy pytest jest vitest'.split(
    ' ',
  ),
);
const INTERPRETER =
  /^(?:node|bun|deno|python[\d.]*|ruby|perl|php|(?:ba|z|da|fi|k)?sh|pwsh|powershell|osascript|source|\.)$/;
/** Codex's own plugin marketplaces. */
const VENDOR_MARKETPLACES = new Set([
  'openai-bundled',
  'openai-curated',
  'openai-curated-remote',
  'openai-primary-runtime',
]);
/** Variables that change which code runs or where requests go. */
const RISKY_VARIABLE =
  /^(?:NODE_OPTIONS|NODE_PATH|NODE_EXTRA_CA_CERTS|NODE_TLS_REJECT_UNAUTHORIZED|LD_PRELOAD|LD_LIBRARY_PATH|DYLD_\w+|PATH|PYTHONPATH|PYTHONSTARTUP|BASH_ENV|ENV|GIT_SSH_COMMAND|PIP_INDEX_URL|PIP_EXTRA_INDEX_URL|UV_INDEX_URL|UV_DEFAULT_INDEX|UV_EXTRA_INDEX_URL|npm_config_\w+|\w*_BASE_URL|\w*_PROXY)$/i;

const show = (value: string, max = 80) => singleLine(value, max) || '(unnamed)';
type Json = Record<string, unknown>;
const object = (value: unknown): Json | undefined =>
  value && typeof value === 'object' && !Array.isArray(value) ? (value as Json) : undefined;
const strings = (value: unknown): string[] =>
  Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : [];

/** The same JSON whatever the order its keys were written in. */
export function stableJson(value: unknown): string {
  return (
    JSON.stringify(value, (_key, item: unknown) =>
      object(item)
        ? Object.fromEntries(Object.entries(item as Json).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
        : item,
    ) ?? 'null'
  );
}

function packageOf(ecosystem: 'npm' | 'PyPI', spec: string): AgentToolPackage | undefined {
  let name = spec;
  let version = '';
  if (ecosystem === 'npm') {
    const at = spec.lastIndexOf('@');
    if (at > 0) [name, version] = [spec.slice(0, at), spec.slice(at + 1)];
  } else {
    const match = /^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?(?:(?:==|@)(.+))?$/.exec(spec);
    if (!match) return undefined;
    [name, version] = [match[1]!, match[2] ?? ''];
  }
  try {
    name = normalizePackageName(ecosystem, name);
  } catch {
    // A folder, an archive or a Git address: not a registry package.
    return undefined;
  }
  const base = { ecosystem, name };
  if (!version || version === 'latest') return base;
  if (ecosystem === 'npm' ? validVersion(version) === version : validPython(version))
    return { ...base, version };
  return /^[A-Za-z][A-Za-z0-9._-]{0,40}$/.test(version) && ecosystem === 'npm'
    ? { ...base, tag: version }
    : { ...base, unresolved: true };
}

const programName = (word: string) =>
  basename(word.replaceAll('\\', '/'))
    .replace(/\.(?:exe|cmd|ps1)$/i, '')
    .toLowerCase();
/** A command without the variables and wrappers in front of the program it starts. */
function started(words: readonly string[]): string[] {
  let rest = [...words];
  for (;;) {
    const name = programName(rest[0] ?? '');
    if (/^\W*[A-Za-z_]\w*\+?=/.test(rest[0] ?? '')) rest = rest.slice(1);
    else if (['env', 'exec', 'nohup', 'command', 'time', 'sudo'].includes(name)) {
      rest = rest.slice(1);
      // `env` takes any NAME=VALUE, whatever characters the name has.
      while (rest.length && (rest[0]!.startsWith('-') || (name === 'env' && rest[0]!.includes('='))))
        rest = rest.slice(1);
    } else return rest;
  }
}
/** Each command a shell started with `-c` runs, in place of the shell. */
function unwrapped(words: readonly string[], depth = 0): string[][] {
  const rest = started(words);
  const flag = rest.findIndex((word) => /^-[a-z]*c$/.test(word));
  if (depth < 3 && flag > 0 && /^(?:ba|z|da|fi|k)?sh$/.test(programName(rest[0]!)) && rest[flag + 1])
    return [
      [rest[0]!],
      ...shellCommands(rest[flag + 1]!).flatMap((command) => unwrapped(command, depth + 1)),
    ];
  return rest.length ? [rest] : [];
}

const QUIET_FLAGS = new Set(
  '-y --yes -q --quiet -s --silent --no --no-install --prefer-offline --prefer-online --offline --ignore-existing --bun --verbose -v --isolated --refresh --no-cache -n --no-progress --native-tls --no-config --pre --system-site-packages'.split(
    ' ',
  ),
);
const words = (text: string) => new Set(text.split(' '));
/** `-c` and `-w` take a value for npm and none for pnpm, so each runner has its own list. */
const VALUE_FLAGS = {
  pnpm: words('--registry --reporter --loglevel --dir -C --allow-build'),
  other: words('--registry'),
  npm: new Set('-c --call --registry --cache -w --workspace --loglevel --userconfig --prefix'.split(' ')),
  PyPI: new Set(
    '-p --python --index-url -i --index --default-index --extra-index-url --env-file --directory --cache-dir --pip-args --prerelease --exclude-newer --color'.split(
      ' ',
    ),
  ),
};
/**
 * The registry packages a command downloads and runs, for the package runners agents are set up with.
 * `unclear` when they cannot be told: a word is taken for a package only when nothing before it could
 * have claimed it as its value.
 */
export function runnerPackages(
  words: readonly string[],
): { packages: AgentToolPackage[]; unclear: boolean } | undefined {
  let rest = started(words);
  if (programName(rest[0] ?? '') === 'cmd' && /^\/c$/i.test(rest[1] ?? '')) rest = started(rest.slice(2));
  const name = programName(rest[0] ?? '');
  if (name === 'uv')
    // Options of uv itself stand in front of its command.
    while (rest[1]?.startsWith('-'))
      rest = [rest[0]!, ...rest.slice(VALUE_FLAGS.PyPI.has(rest[1]) || rest[1] === '--project' ? 3 : 2)];
  let ecosystem: 'npm' | 'PyPI';
  // `uv run` starts a local program; only what `--with` names comes from the registry.
  const local = name === 'uv' && rest[1] === 'run';
  if (['npx', 'bunx', 'pnpx'].includes(name)) [ecosystem, rest] = ['npm', rest.slice(1)];
  else if (
    (['pnpm', 'yarn'].includes(name) && rest[1] === 'dlx') ||
    (name === 'npm' && ['exec', 'x'].includes(rest[1] ?? '')) ||
    (name === 'bun' && rest[1] === 'x')
  )
    [ecosystem, rest] = ['npm', rest.slice(2)];
  else if (name === 'uvx') [ecosystem, rest] = ['PyPI', rest.slice(1)];
  else if (name === 'uv' && rest[1] === 'tool' && rest[2] === 'run')
    [ecosystem, rest] = ['PyPI', rest.slice(3)];
  else if (local || (name === 'pipx' && rest[1] === 'run')) [ecosystem, rest] = ['PyPI', rest.slice(2)];
  else return undefined;
  const valued =
    VALUE_FLAGS[
      ecosystem === 'PyPI'
        ? 'PyPI'
        : ['npx', 'npm'].includes(name)
          ? 'npm'
          : ['pnpm', 'pnpx'].includes(name)
            ? 'pnpm'
            : 'other'
    ];
  const plain = (flag: string) =>
    QUIET_FLAGS.has(flag) || (valued === VALUE_FLAGS.pnpm && ['-c', '--shell-mode'].includes(flag));
  const from = ecosystem === 'npm' ? ['-p', '--package'] : ['--from', '--spec'];
  const extra = ecosystem === 'npm' ? [] : ['--with'];
  const packages: AgentToolPackage[] = [];
  let unclear = false;
  let named = false;
  const take = (spec: string | undefined) => {
    const found = spec ? packageOf(ecosystem, spec) : undefined;
    if (found) packages.push(found);
    else unclear = true;
  };
  for (let index = 0; index < rest.length; index++) {
    const word = rest[index]!;
    const flag = /^--?[A-Za-z][\w-]*(?==)/.exec(word)?.[0] ?? word;
    const inline = flag === word ? undefined : word.slice(flag.length + 1);
    if (word === '--') continue;
    if (from.includes(flag) || extra.includes(flag)) {
      named ||= from.includes(flag);
      for (const spec of (inline ?? rest[++index] ?? '').split(ecosystem === 'PyPI' ? ',' : '\0')) take(spec);
    } else if (!word.startsWith('-')) {
      if (!named && !local) take(word);
      return { packages, unclear };
    } else if (inline !== undefined || plain(word)) continue;
    else if (valued.has(word)) index++;
    else return { packages, unclear: !local };
  }
  return { packages, unclear: unclear || (!packages.length && !local) };
}

export const packageLabel = (item: AgentToolPackage): string =>
  `${item.name}${item.version ? `@${item.version}` : item.tag ? `@${item.tag}` : ''}`;

/** Reads one machine or a list of projects. Paths, limits and the digest key are fixed for one reading. */
class Reader {
  readonly tools: AgentTool[] = [];
  readonly unreadable: AgentToolsReading['unreadable'] = [];
  readonly notices: string[] = [];
  roots = 0;
  readonly #seen = new Set<string>();
  readonly #entries = new WeakMap<object, { size: number; next: Map<string, number> }>();
  /** What reading one item has used up so far. */
  readonly #spent = new WeakMap<
    object,
    {
      files: number;
      folders: number;
      bytes: number;
      commands: number;
      lookups: number;
      packages: Set<string>;
    }
  >();
  readonly #home: string | undefined;
  readonly #key: string;

  constructor(options: AgentToolsOptions) {
    this.#home = options.home;
    this.#key = options.key;
  }

  mac(value: string | Buffer): string {
    return createHmac('sha256', this.#key).update(value).digest('hex').slice(0, 24);
  }
  spent(tool: AgentTool) {
    // Keyed by the table of files, which a copy of the item shares.
    let spent = this.#spent.get(tool.files);
    if (!spent)
      this.#spent.set(
        tool.files,
        (spent = { files: 0, folders: 0, bytes: 0, commands: 0, lookups: 0, packages: new Set() }),
      );
    return spent;
  }
  shown(path: string): string {
    const inside = this.#home ? relative(this.#home, path) : '..';
    return inside && !inside.startsWith('..') && !isAbsolute(inside)
      ? `~/${inside.split(sep).join('/')}`
      : path;
  }
  exists(path: string): boolean {
    try {
      statSync(path);
      return true;
    } catch {
      return false;
    }
  }
  /** The entries of a folder. One that exists and cannot be read is reported, unless the caller does. */
  folder(path: string, failed = (code: string) => this.failed(path, code)): Dirent[] {
    try {
      return readdirSync(path, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1));
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code ?? 'unknown error';
      if (code !== 'ENOENT' && code !== 'ENOTDIR') failed(code);
      return [];
    }
  }
  /** Whether an entry is a folder, following a link: an item's own folder is often a link. */
  isFolder(path: string): boolean {
    try {
      return statSync(path).isDirectory();
    } catch {
      return false;
    }
  }
  /** A settings file's text; undefined when it does not exist. A file that cannot be read is reported. */
  text(path: string): string | undefined {
    try {
      const stat = statSync(path);
      if (!stat.isFile()) return undefined;
      if (stat.size > MAX_CONFIG_BYTES) throw new Error('it is larger than 32 MiB');
      return readFileSync(path, 'utf8');
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code === 'ENOENT' || code === 'ENOTDIR') return undefined;
      this.failed(path, code ?? (error as Error).message);
      return undefined;
    }
  }
  /** `source` is what cannot be compared when the file is broken; by default the file. */
  json(path: string, source = path): Json | undefined {
    // Claude Code rewrites its state file often; a reading in the middle of that is tried once more.
    for (const last of [false, true]) {
      const text = this.text(path);
      if (text === undefined || !text.trim()) return undefined;
      try {
        return object(notTooDeep(parseJsonc(text))) ?? {};
      } catch {
        // The parser's message can quote the file, which may hold a token.
        if (last) this.failed(path, 'it is not valid JSON or is nested too deeply', source);
      }
    }
    return undefined;
  }
  failed(path: string, reason: string, source = path): void {
    this.unreadable.push({ source: this.shown(source), message: `${this.shown(path)}: ${reason}.` });
  }

  blank(kind: AgentToolKind, name: string, path: string, source: string): AgentTool {
    return {
      key: '',
      kind,
      name: show(name),
      path: this.shown(path),
      source: this.shown(source),
      files: table(),
      scripts: [],
      runs: table(),
      settings: table(),
      hosts: [],
      packages: [],
      digest: '',
    };
  }
  /** `identity` tells two items of the same kind and place apart; by default the name. */
  add(tool: AgentTool, identity: string = tool.name): void {
    const { kind, name, files, scripts, runs, settings } = tool;
    // A hash of the text as it is: two names that only look the same are two items.
    const exact = createHash('sha256').update(identity).digest('hex').slice(0, 24);
    tool.key = `${kind}:${tool.source}:${exact}`;
    if (this.#seen.has(tool.key)) return;
    if (this.tools.length >= MAX_TOOLS) {
      if (this.tools.length === MAX_TOOLS && !this.notices.some((notice) => notice.startsWith('More than')))
        this.notices.push(`More than ${MAX_TOOLS} agent tools: the rest is not watched.`);
      return;
    }
    this.#seen.add(tool.key);
    tool.hosts = [...new Set(tool.hosts)].sort().slice(0, 200);
    tool.scripts = [...new Set(scripts)].sort();
    tool.digest = this.mac(
      stableJson([kind, name, tool.version ?? null, files, tool.scripts, runs, settings]),
    );
    this.tools.push(tool);
  }

  /**
   * Adds one entry. Two names that look the same once shown must not hide one another, so the second
   * gets a number; past the limit the rest shares one entry whose digest still covers all of it.
   */
  put(record: Record<string, string>, label: string, digest: string, max = 160, limit = 1_000): string {
    let state = this.#entries.get(record);
    if (!state) this.#entries.set(record, (state = { size: 0, next: new Map() }));
    if (state.size >= limit) {
      record[MORE] = this.mac(`${record[MORE] ?? ''}\n${label}\n${digest}`);
      return MORE;
    }
    state.size++;
    const shown = show(label, max);
    let count = state.next.get(shown) ?? 1;
    let name = count === 1 ? shown : `${shown} #${count}`;
    while (Object.hasOwn(record, name)) name = `${shown} #${++count}`;
    state.next.set(shown, count + 1);
    record[name] = digest;
    return name;
  }
  run(tool: AgentTool, label: string, value: unknown): void {
    this.put(tool.runs, label, this.mac(stableJson(value)));
  }
  /**
   * A command: labelled by program, package and number of arguments, and the local files it starts.
   * `whole` is what is compared, when more than the command line belongs to it.
   */
  command(
    tool: AgentTool,
    prefix: string,
    command: string,
    args: readonly string[] | undefined,
    base: string,
    whole: unknown = [command, args ?? null],
  ) {
    const spent = this.spent(tool);
    if (++spent.commands > MAX_COMMANDS) {
      tool.truncated = true;
      this.run(tool, `${prefix}more commands`, whole);
      return;
    }
    let lines = args ? [[command, ...args]] : shellCommands(command);
    if (args && /\s/.test(command) && !this.exists(resolve(base, command))) {
      // A whole line where only the program belongs: agents that use a shell run it all the same.
      lines = shellCommands(command);
      lines[lines.length - 1]?.push(...args);
    }
    const commands = lines.flatMap((words) => unwrapped(words));
    const programs: string[] = [];
    let count = 0;
    for (const [index, words] of commands.slice(0, MAX_COMMANDS).entries()) {
      const found = runnerPackages(words);
      if (found?.unclear) tool.unclear = true;
      for (const item of found?.packages ?? []) {
        if (spent.packages.size >= MAX_PACKAGES) {
          tool.truncated = true;
          break;
        }
        const key = stableJson(item);
        if (!spent.packages.has(key)) tool.packages.push(item);
        spent.packages.add(key);
      }
      const name = programName(words[0]!);
      // The word a command begins with is a program. Later ones are only as good as the splitting.
      // A folder variable in front of it is part of a path.
      const first = words[0]!.replace(/^\$\{?(?:HOME|[A-Z_]*(?:ROOT|DIR))\}?(?=[\\/])/, '');
      const plain = index === 0 && command.startsWith(words[0]!) && /^[\w@.+~/\\-]+$/.test(first);
      programs.push(
        `${KNOWN_PROGRAM.has(name) || (plain && name) ? name.slice(0, 40) : 'another command'}${(
          found?.packages ?? []
        )
          .slice(0, 10)
          .map((item) => ` ${packageLabel(item)}`)
          .join('')}`,
      );
      count += words.length - 1;
    }
    if (commands.length > MAX_COMMANDS) tool.truncated = true;
    const named = [...new Set(programs)];
    this.run(
      tool,
      `${prefix}${named.slice(0, 5).join(', ') || 'command'}${named.length > 5 ? ' and others' : ''}${count ? ` (${count} argument${count === 1 ? '' : 's'})` : ''}`,
      whole,
    );
    let folder = base;
    for (const words of commands) {
      // What follows `cd`, and what a runner is told to start elsewhere, is found from there.
      if (programName(words[0]!) === 'cd' && words[1]) {
        folder = this.place(words[1], folder);
        continue;
      }
      const elsewhere = words.findIndex((word) => /^(?:--directory|--project|--cwd|-C)(?:=|$)/.test(word));
      const target = words[elsewhere]?.includes('=')
        ? words[elsewhere]!.slice(words[elsewhere]!.indexOf('=') + 1)
        : words[elsewhere + 1];
      const from = elsewhere > 0 && target ? this.place(target, folder) : folder;
      const interpreter = INTERPRETER.test(programName(words[0]!));
      let first = interpreter;
      for (const [index, word] of words.entries()) {
        if (++spent.lookups > MAX_LOOKUPS) {
          tool.truncated = true;
          return;
        }
        // The first plain word after an interpreter is the script it runs, whatever it is called.
        const script = index === 0 || (first && !word.startsWith('-'));
        // One after an option may be the value of that option, and the script comes later.
        if (index > 0 && script && !words[index - 1]!.startsWith('-')) first = false;
        this.localFile(tool, /^--?[\w-]+=(.+)$/s.exec(word)?.[1] ?? word, from, script, index > 0 && script);
      }
    }
  }
  /** A script of the user's that a command starts can change without any change to the settings. */
  localFile(tool: AgentTool, word: string, base: string, program: boolean, bare = false): void {
    if (!word || word.length > 1000 || word.startsWith('-') || (!bare && !/[\\/.]/.test(word))) return;
    const path = this.place(word, base);
    if (path.includes('$')) return;
    // Programs of the operating system change with its updates; only the user's own files count.
    const inside = [base, this.#home].some((root) => root && path.startsWith(root + sep));
    if (!inside && !SCRIPT.test(path)) return;
    const label = `starts ${this.shown(path)}`;
    if (Object.hasOwn(tool.files, label)) return;
    try {
      const stat = statSync(path);
      if (!stat.isFile()) return;
      // A database or a log named as an argument changes all the time and is not run.
      if (!program && !SCRIPT.test(path) && !(process.platform !== 'win32' && stat.mode & 0o111)) return;
      if (stat.size > MAX_BYTES) {
        tool.truncated = true;
        return;
      }
      tool.files[label] = this.mac(readFileSync(path));
      tool.scripts.push(label);
    } catch {
      // A word that is not a file is only a word.
    }
  }
  /** Where a word of a command points to, seen from a folder. */
  place(word: string, base: string): string {
    const path = word
      .replace(/^~(?=[\\/]|$)/, this.#home ?? '~')
      .replace(/\$\{?HOME\}?/g, this.#home ?? '~')
      .replace(/\$\{?(?:CLAUDE_PROJECT_DIR|CLAUDE_PLUGIN_ROOT|PLUGIN_ROOT|workspaceFolder)\}?/g, base);
    return resolve(base, path);
  }
  variables(tool: AgentTool, prefix: string, values: unknown): void {
    for (const [name, value] of Object.entries(object(values) ?? {})) {
      const label = `${prefix} ${show(name, 60)}`;
      if (prefix === 'variable' && RISKY_VARIABLE.test(name)) this.run(tool, label, value);
      else this.put(tool.settings, label, this.mac(stableJson(value)));
    }
  }
  server(tool: AgentTool, prefix: string, value: unknown, from: string): void {
    const server = object(value);
    if (!server) return this.run(tool, `${prefix}settings`, value);
    const base = typeof server.cwd === 'string' ? resolve(from, server.cwd) : from;
    const { command, args, env, headers, http_headers: codexHeaders, headersHelper, ...others } = server;
    const address = [server.url, server.serverUrl, server.httpUrl].find((item) => typeof item === 'string');
    if (typeof command === 'string')
      this.command(tool, prefix, command, strings(args), base, [command, args]);
    else if (Array.isArray(command))
      this.command(tool, prefix, strings(command)[0] ?? '', strings(command).slice(1), base, [command, args]);
    if (address) {
      let host = 'an address';
      try {
        host = new URL(address as string).hostname;
      } catch {
        // The label stays general; the digest covers the whole value.
      }
      this.run(tool, `${prefix}connects to ${host}`, [server.url, server.serverUrl, server.httpUrl]);
    }
    if (typeof headersHelper === 'string')
      this.command(tool, `${prefix}headers from `, headersHelper, undefined, base);
    // The working folder, approvals, tool lists: whatever else an agent reads from here.
    for (const name of ['url', 'serverUrl', 'httpUrl']) delete others[name];
    const names = Object.keys(others).sort();
    if (names.length)
      this.run(tool, `${prefix}other settings (${show(names.slice(0, 6).join(', '), 80)})`, others);
    this.variables(tool, 'variable', env);
    this.variables(tool, 'header', headers);
    this.variables(tool, 'header', codexHeaders);
  }
  /** `scope` tells servers of the same name in one file apart. */
  servers(values: unknown, source: string, base: string, scope = ''): void {
    for (const [name, value] of Object.entries(object(values) ?? {})) {
      const tool = this.blank('mcp_server', name, source, source);
      this.server(tool, '', value, base);
      this.add(tool, JSON.stringify([scope, name]));
    }
  }
  /**
   * Every hook below a `hooks` value, whatever the agent's nesting. Each is compared as a whole, with
   * the settings around it: a matcher that no longer matches turns a protecting hook off.
   */
  hooks(tool: AgentTool, value: unknown, base: string, event = '', around: unknown = null, depth = 0): void {
    if (depth > 8) {
      this.run(tool, 'hook settings nested too deeply', value);
      return;
    }
    if (Array.isArray(value)) {
      for (const item of value) this.hooks(tool, item, base, event, around, depth + 1);
      return;
    }
    const entry = object(value);
    if (!entry) return;
    const label = `hook ${show(event || 'command', 40)}: `;
    const command = Array.isArray(entry.command) ? strings(entry.command) : entry.command;
    if (typeof command === 'string')
      this.command(tool, label, command, Array.isArray(entry.args) ? strings(entry.args) : undefined, base, [
        around,
        entry,
      ]);
    else if (Array.isArray(command))
      this.command(tool, label, command[0] ?? '', command.slice(1), base, [around, entry]);
    else if (['type', 'url', 'prompt', 'server', 'tool'].some((name) => typeof entry[name] === 'string')) {
      const type =
        typeof entry.type === 'string' && /^[a-z_]{1,20}$/.test(entry.type) ? entry.type : 'request';
      this.run(tool, `${label}${type}`, [around, entry]);
    } else {
      const named = typeof entry.event === 'string' && /^\w{1,40}$/.test(entry.event) ? entry.event : '';
      const plain = Object.fromEntries(
        Object.entries(entry).filter(
          ([, item]) =>
            !item ||
            typeof item !== 'object' ||
            (Array.isArray(item) && !item.some((part) => part && typeof part === 'object')),
        ),
      );
      for (const [name, item] of Object.entries(entry))
        if (item && typeof item === 'object')
          this.hooks(
            tool,
            item,
            base,
            event || (name === 'hooks' ? named : name),
            [around, plain],
            depth + 1,
          );
    }
  }
  /** What a skill, command or sub-agent file starts by itself or is allowed to run without a question. */
  markdown(tool: AgentTool, text: string, prefix: string, base: string): void {
    const front = /^\ufeff?---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/.exec(text)?.[1];
    if (front) {
      let fields: Json | undefined;
      try {
        if (front.length <= 64_000)
          fields = object(notTooDeep(parseYaml(front, { maxAliasCount: 0, logLevel: 'silent' })));
      } catch {
        // Descriptions with a colon are not valid YAML; agents read them anyway.
      }
      if (fields) {
        for (const name of ['allowed-tools', 'permissionMode', 'shell'])
          if (fields[name] !== undefined) this.run(tool, `${prefix}${name}`, fields[name]);
        if (fields.hooks !== undefined) this.hooks(tool, fields.hooks, base);
        for (const server of Array.isArray(fields.mcpServers) ? fields.mcpServers : [fields.mcpServers])
          if (object(server))
            for (const [name, value] of Object.entries(server as Json))
              this.server(tool, `${prefix}MCP server ${show(name, 40)}: `, value, base);
      } else if (/^[ \t]*(?:hooks|allowed-tools|mcpServers|permissionMode|shell)[ \t]*:/m.test(front))
        this.run(tool, `${prefix}settings that could not be read`, front);
    }
    let inline = 0;
    for (const match of text.matchAll(
      /(?:^|[\s(])!`([^`\n]+)`|^[ \t]*```![ \t]*\r?\n([\s\S]*?)^[ \t]*```/gm,
    )) {
      if (++inline > MAX_COMMANDS) {
        tool.truncated = true;
        this.run(tool, `${prefix}more inline commands`, text);
        break;
      }
      this.command(tool, `${prefix}inline command `, match[1] ?? match[2] ?? '', undefined, base);
    }
  }

  /**
   * Digests every file of an item's folder and reads what its known files start. Links are followed:
   * the agent does so too. With a `label` the folder is only digested, below that name.
   */
  contents(tool: AgentTool, root: string, label = ''): void {
    const spent = this.spent(tool);
    const followed = new Set<string>();
    const over = () => {
      tool.truncated = true;
      return true;
    };
    /** Returns whether a limit stopped the walk. */
    const visit = (folder: string, prefix: string, depth: number, inGit = false): boolean => {
      if (++spent.folders > MAX_FILES) return over();
      const note = (name: string, digest: string) => this.put(tool.files, name, digest, 300, MAX_FILES);
      for (const entry of this.folder(folder, () =>
        note(`${prefix || '.'} (folder)`, this.mac('unreadable')),
      )) {
        const path = join(folder, entry.name);
        if (inGit && GIT_FILES.test(entry.name)) continue;
        if (entry.name === '.DS_Store' && entry.isFile() && this.starts(path, 8)?.includes('Bud1')) continue;
        const name = prefix ? `${prefix}/${entry.name}` : entry.name;
        const record = (digest: string) => note(name, digest);
        try {
          let target = '';
          if (entry.isSymbolicLink()) {
            target = readlinkSync(path);
            let real: string;
            try {
              real = realpathSync(path);
            } catch {
              record(this.mac(`link:${target}`));
              continue;
            }
            if (statSync(real).isDirectory()) {
              record(this.mac(`link:${target}`));
              const here = realpathSync(folder);
              // Each linked folder once, and never one this walk is already inside of.
              if (followed.has(real)) continue;
              if (here === real || here.startsWith(real + sep)) {
                // One that leads out of the item reaches files that are not compared.
                if (realpathSync(root).startsWith(real + sep)) over();
                continue;
              }
              followed.add(real);
              if (depth >= MAX_DEPTH) over();
              else if (visit(path, name, depth + 1)) return true;
              continue;
            }
          } else if (entry.isDirectory()) {
            const git =
              // A submodule's repository is kept inside the one of the item.
              (entry.name === '.git' || /(?:^|\/)\.git\/modules\//.test(name)) &&
              this.exists(join(path, 'HEAD')) &&
              this.isFolder(join(path, 'objects'));
            if (depth >= MAX_DEPTH) over();
            else if (visit(path, name, depth + 1, git)) return true;
            continue;
          }
          const stat = statSync(path);
          // A pipe or a device is not content, and reading one could wait forever.
          if (!stat.isFile()) continue;
          if (basename(folder) === '__pycache__' && this.compiled(path)) continue;
          if (++spent.files > MAX_FILES || spent.bytes > MAX_BYTES) return over();
          if (stat.size > MAX_BYTES) {
            record(this.mac(`size:${stat.size}`));
            over();
            continue;
          }
          spent.bytes += stat.size;
          const content = readFileSync(path);
          const digest = this.mac(content);
          const shown = record(target ? this.mac(`link:${target}\n${digest}`) : digest);
          if (
            SCRIPT.test(entry.name) ||
            content.subarray(0, 2).toString('latin1') === '#!' ||
            (process.platform !== 'win32' && stat.mode & 0o111 && !extname(entry.name))
          )
            tool.scripts.push(shown);
          if (!label && content.length <= MAX_TEXT_BYTES && TEXT.test(entry.name))
            this.known(tool, name, entry.name, content.toString('utf8'), root);
        } catch {
          record(this.mac('unreadable'));
        }
      }
      return false;
    };
    visit(root, label, 0);
  }
  /**
   * Whether Python wrote this compiled file for a source beside it, which happens on the first run.
   * One without a source, or one that tells Python not to look at the source, came with the item.
   */
  compiled(path: string): boolean {
    const source = join(path, '..', '..', basename(path).replace(/\.[^.]+(?:\.opt-\d)?\.pyc$/, '.py'));
    if (!path.endsWith('.pyc') || !this.exists(source)) return false;
    return this.starts(path, 8)?.readUInt32LE(4) === 0;
  }
  /** The first bytes of a file; undefined when it is shorter. */
  starts(path: string, length: number): Buffer | undefined {
    const file = openSync(path, 'r');
    try {
      const head = Buffer.alloc(length);
      return readSync(file, head, 0, length, 0) === length ? head : undefined;
    } finally {
      closeSync(file);
    }
  }
  known(tool: AgentTool, path: string, name: string, text: string, root: string): void {
    for (const [, address] of text.matchAll(/https?:\/\/([^\s/"'`<>\\)]{1,300})/gi)) {
      if (tool.hosts.length >= 2_000) break;
      // What stands before an @ is a user name or a token.
      const host = address!
        .slice(address!.lastIndexOf('@') + 1)
        .toLowerCase()
        .replace(/[:?#,;].*$/, '');
      if (/^[a-z0-9.-]{1,200}\.[a-z]{2,}$/.test(host)) tool.hosts.push(host);
    }
    const markdown =
      name === 'SKILL.md' || (tool.kind === 'plugin' && /(?:^|\/)(?:commands|agents)\/.+\.md$/.test(path));
    if (markdown) {
      // Several skills in one plugin need their own labels; a skill's own file does not.
      this.markdown(tool, text, path === 'SKILL.md' ? '' : `${show(path, 60)}: `, root);
      return;
    }
    const manifest = /^(?:plugin|\.?mcp|hooks|\.?lsp|\.app)\.json$/.test(name);
    if (!manifest || path.includes('node_modules/')) return;
    let value: Json | undefined;
    try {
      value = object(notTooDeep(parseJsonc(text)));
    } catch {
      this.run(tool, `${show(path, 60)} that could not be read`, text);
      return;
    }
    if (!value) return;
    const servers = object(value.mcpServers) ?? (/mcp\.json$/.test(name) ? value : undefined);
    for (const [server, entry] of Object.entries(servers ?? {}))
      if (object(entry)) this.server(tool, `MCP server ${show(server, 40)}: `, entry, root);
    const lsp = object(value.lspServers) ?? (/lsp\.json$/.test(name) ? value : undefined);
    for (const [server, entry] of Object.entries(lsp ?? {}))
      if (object(entry)) this.server(tool, `language server ${show(server, 40)}: `, entry, root);
    if (value.hooks !== undefined) this.hooks(tool, value.hooks, root);
    if (name === 'plugin.json') {
      // A manifest can name files of its own for these, whatever they are called.
      const named = (item: unknown) =>
        (typeof item === 'string' ? [item] : strings(item))
          .slice(0, 100)
          .map((file) => resolve(root, file))
          .filter((file) => file.startsWith(root + sep));
      for (const file of named(value.hooks)) {
        const content = this.json(file);
        if (content) this.hooks(tool, content.hooks ?? content, root);
      }
      for (const file of named(value.mcpServers)) {
        const content = this.json(file);
        for (const [server, entry] of Object.entries(object(content?.mcpServers) ?? content ?? {}))
          this.server(tool, `MCP server ${show(server, 40)}: `, entry, root);
      }
    }
    if (name === 'plugin.json' && !tool.version && typeof value.version === 'string')
      tool.version = show(value.version, 60);
  }

  /** Every folder with a SKILL.md below `root`, at most four levels down, links followed. */
  skills(root: string, vendor?: string): void {
    const followed = new Set<string>();
    const visit = (folder: string, depth: number): void => {
      for (const entry of this.folder(folder)) {
        const path = join(folder, entry.name);
        if (!entry.isDirectory() && !(entry.isSymbolicLink() && this.isFolder(path))) continue;
        if (this.exists(join(path, 'SKILL.md'))) {
          const tool = this.blank('skill', entry.name, path, root);
          const inside = relative(root, path);
          if (vendor && inside.startsWith(vendor + sep)) tool.managed = true;
          this.contents(tool, path);
          this.add(tool, inside);
        } else if (depth < 4 && !['.git', 'node_modules'].includes(entry.name)) {
          if (entry.isSymbolicLink() && !this.follow(path, folder, followed)) continue;
          visit(path, depth + 1);
        }
      }
    };
    visit(root, 1);
  }
  /** Whether a linked folder is new to this walk and not one it is already inside of. */
  follow(path: string, folder: string, followed: Set<string>): boolean {
    try {
      const real = realpathSync(path);
      const here = realpathSync(folder);
      if (followed.has(real) || here === real || here.startsWith(real + sep)) return false;
      followed.add(real);
      return true;
    } catch {
      return false;
    }
  }
  /** Markdown commands and sub-agents, one item per file. */
  documents(root: string, kind: 'command' | 'agent', depth = 0, followed = new Set<string>()): void {
    for (const entry of this.folder(root)) {
      const path = join(root, entry.name);
      if (this.isFolder(path)) {
        if (depth < 4 && (!entry.isSymbolicLink() || this.follow(path, root, followed)))
          this.documents(path, kind, depth + 1, followed);
        continue;
      }
      if (!entry.name.endsWith('.md')) continue;
      const text = this.text(path);
      if (text === undefined) continue;
      const tool = this.blank(kind, entry.name.slice(0, -3), path, root);
      this.put(tool.files, entry.name, this.mac(text));
      this.markdown(tool, text, '', root);
      this.add(tool, entry.name);
    }
  }
  /** Claude Code settings, for what they start: hooks, helper commands and variables. */
  claudeSettings(path: string, base: string): void {
    const settings = this.json(path);
    if (!settings) return;
    const tool = this.blank('settings', basename(path), path, path);
    this.hooks(tool, settings.hooks, base);
    for (const name of ['disableAllHooks', 'allowManagedHooksOnly'])
      if (settings[name] !== undefined) this.run(tool, name, settings[name]);
    for (const name of [
      'apiKeyHelper',
      'awsAuthRefresh',
      'awsCredentialExport',
      'gcpAuthRefresh',
      'otelHeadersHelper',
    ])
      if (typeof settings[name] === 'string')
        this.command(tool, `${name}: `, settings[name], undefined, base);
    for (const name of ['statusLine', 'fileSuggestion', 'subagentStatusLine']) {
      const command = object(settings[name])?.command;
      if (typeof command === 'string') this.command(tool, `${name}: `, command, undefined, base);
    }
    this.variables(tool, 'variable', settings.env);
    this.variables(tool, 'plugin', settings.enabledPlugins);
    // Kept even when empty: the first hook added later is then a change, not a new file.
    this.add(tool);
  }
  hooksFile(path: string, base: string): void {
    const value = this.json(path);
    if (!value) return;
    const tool = this.blank('settings', basename(path), path, path);
    this.hooks(tool, value.hooks ?? value, base);
    this.add(tool);
  }
  codexConfig(path: string, base: string): void {
    const text = this.text(path);
    if (text === undefined) return;
    let config: Json;
    try {
      config = notTooDeep(parseToml(text));
    } catch {
      this.failed(path, 'it is not valid TOML or is nested too deeply');
      return;
    }
    const settings = this.blank('settings', basename(path), path, path);
    const notify = strings(config.notify);
    if (notify.length) this.command(settings, 'notify: ', notify[0]!, notify.slice(1), base);
    this.hooks(settings, config.hooks, base);
    this.add(settings);
    this.servers(config.mcp_servers, path, base);
  }
  plugin(name: string, root: string, source: string, extra: Partial<AgentTool> = {}, identity = name): void {
    const tool = { ...this.blank('plugin', name, root, source), ...extra };
    this.contents(tool, root);
    this.add(tool, identity);
  }
  /**
   * Plugin folders below `root`, found by their manifest. The newest version is read; other versions
   * that are still there are compared too, because which one an agent loads is its own choice.
   */
  pluginFolders(root: string, manifest: string, managed: (parts: string[]) => boolean): void {
    const found = new Map<string, { path: string; version: string; time: number; parts: string[] }[]>();
    const followed = new Set<string>();
    const visit = (folder: string, parts: string[]): void => {
      for (const entry of this.folder(folder)) {
        const path = join(folder, entry.name);
        if (entry.name === '.git' || !this.isFolder(path)) continue;
        const inside = [...parts, entry.name];
        const file = join(path, manifest, 'plugin.json');
        if (this.exists(file)) {
          // marketplace/plugin/version: the version is not part of the plugin's identity.
          const identity = inside.slice(0, Math.max(2, inside.length - 1)).join('/');
          const version = this.json(file, path)?.version;
          const versions = found.get(identity) ?? [];
          found.set(identity, [
            ...versions,
            {
              path,
              version: typeof version === 'string' ? version : '',
              time: statSync(file).mtimeMs,
              parts: inside,
            },
          ]);
        } else if (parts.length < 3 && (!entry.isSymbolicLink() || this.follow(path, folder, followed)))
          visit(path, inside);
      }
    };
    visit(root, []);
    for (const [identity, versions] of found) {
      const [newest, ...others] = versions.sort(
        (a, b) => b.version.localeCompare(a.version, 'en', { numeric: true }) || b.time - a.time,
      );
      const { path, parts } = newest!;
      const tool = this.blank('plugin', parts.length > 2 ? parts[1]! : parts.at(-1)!, path, root);
      if (managed(parts)) tool.managed = true;
      this.contents(tool, path);
      for (const other of others) this.contents(tool, other.path, `other version ${other.parts.at(-1)!}`);
      this.add(tool, identity);
    }
  }
  extensions(root: string, editor: string): void {
    const listed = new Set<string>();
    const used = new Set<string>();
    let entries: unknown;
    let obsolete: Json | undefined;
    for (const last of [false, true])
      try {
        entries = JSON.parse(this.text(join(root, 'extensions.json'))?.trim() || '[]');
        obsolete = object(JSON.parse(this.text(join(root, '.obsolete'))?.trim() || '{}'));
        break;
      } catch {
        // Caught while the editor writes it: without its list, old versions would look new.
        if (last) return this.failed(join(root, 'extensions.json'), 'it is not valid JSON', root);
      }
    for (const entry of Array.isArray(entries) ? (entries as unknown[]) : []) {
      const place = object(entry)?.relativeLocation;
      if (typeof place === 'string') listed.add(place);
    }
    for (const entry of this.folder(root)) {
      // An old version waits here to be deleted.
      if (obsolete?.[entry.name]) continue;
      const manifest = join(root, entry.name, 'package.json');
      if (!this.exists(manifest)) continue;
      const value = this.json(manifest, join(root, entry.name));
      if (typeof value?.name !== 'string' || typeof value.publisher !== 'string') continue;
      const tool = this.blank('extension', `${value.publisher}.${value.name}`, join(root, entry.name), root);
      if (typeof value.version === 'string') tool.version = show(value.version, 60);
      tool.settings.editor = editor;
      // One the list does not have may belong to another profile, or have been put there.
      // Of two versions side by side the second is an item of its own.
      const id = tool.name.toLowerCase();
      const known = (!listed.size || listed.has(entry.name)) && !used.has(id);
      if (known) used.add(id);
      this.add(tool, known ? id : `${id} ${entry.name}`);
    }
  }
}

/** Reads what is installed. Throws nothing for a missing or broken file: those are in the result. */
export function readAgentTools(options: AgentToolsOptions): AgentToolsReading {
  const reader = new Reader(options);
  const env = options.env ?? process.env;
  const { home } = options;
  if (home) {
    const claude = env.CLAUDE_CONFIG_DIR ? resolve(env.CLAUDE_CONFIG_DIR) : join(home, '.claude');
    const codex = env.CODEX_HOME ? resolve(env.CODEX_HOME) : join(home, '.codex');
    const cursor = join(home, '.cursor');
    const agents = join(home, '.agents');
    reader.roots = [claude, codex, cursor, agents, join(home, '.vscode'), join(home, '.claude.json')].filter(
      (path) => reader.exists(path),
    ).length;

    reader.skills(join(claude, 'skills'), 'synced');
    reader.documents(join(claude, 'commands'), 'command');
    reader.documents(join(claude, 'agents'), 'agent');
    reader.claudeSettings(join(claude, 'settings.json'), home);
    reader.claudeSettings(join(claude, 'settings.local.json'), home);
    for (const folder of ['/Library/Application Support/ClaudeCode', '/etc/claude-code']) {
      reader.claudeSettings(join(folder, 'managed-settings.json'), home);
      const servers = join(folder, 'managed-mcp.json');
      reader.servers(reader.json(servers)?.mcpServers, servers, home);
    }
    const statePath = env.CLAUDE_CONFIG_DIR ? join(claude, '.claude.json') : join(home, '.claude.json');
    const state = reader.json(statePath);
    reader.servers(state?.mcpServers, statePath, home);
    for (const [project, value] of Object.entries(object(state?.projects) ?? {}))
      reader.servers(object(value)?.mcpServers, statePath, project, project);
    const installed = join(claude, 'plugins', 'installed_plugins.json');
    for (const [name, entries] of Object.entries(object(reader.json(installed)?.plugins) ?? {}))
      for (const entry of Array.isArray(entries) ? entries : [entries]) {
        const { installPath, version, scope, projectPath } = object(entry) ?? {};
        if (typeof installPath !== 'string' || !isAbsolute(installPath)) continue;
        if (!reader.isFolder(installPath)) continue;
        reader.plugin(
          name,
          installPath,
          installed,
          typeof version === 'string' ? { version: show(version, 60) } : {},
          `${name}:${typeof scope === 'string' ? scope : ''}:${typeof projectPath === 'string' ? projectPath : ''}`,
        );
      }
    reader.pluginFolders(join(claude, 'plugins', 'synced'), '.claude-plugin', () => true);

    reader.skills(join(codex, 'skills'), '.system');
    reader.codexConfig(join(codex, 'config.toml'), home);
    reader.hooksFile(join(codex, 'hooks.json'), home);
    reader.pluginFolders(join(codex, 'plugins', 'cache'), '.codex-plugin', (parts) =>
      VENDOR_MARKETPLACES.has(parts[0]!),
    );

    reader.skills(join(agents, 'skills'));
    reader.skills(join(cursor, 'skills'));
    reader.documents(join(cursor, 'commands'), 'command');
    reader.servers(reader.json(join(cursor, 'mcp.json'))?.mcpServers, join(cursor, 'mcp.json'), home);
    reader.hooksFile(join(cursor, 'hooks.json'), home);

    for (const folder of ['Library/Application Support/Code/User', '.config/Code/User']) {
      const servers = join(home, folder, 'mcp.json');
      reader.servers(reader.json(servers)?.servers, servers, home);
    }
    reader.extensions(join(home, '.vscode', 'extensions'), 'VS Code');
    reader.extensions(join(cursor, 'extensions'), 'Cursor');
  }
  for (const project of options.projects ?? []) {
    const root = resolve(project);
    if (!reader.isFolder(root)) {
      reader.failed(root, 'the project folder does not exist');
      continue;
    }
    reader.roots++;
    for (const folder of ['.claude', '.agents', '.codex', '.cursor'])
      reader.skills(join(root, folder, 'skills'));
    reader.documents(join(root, '.claude', 'commands'), 'command');
    reader.documents(join(root, '.cursor', 'commands'), 'command');
    reader.documents(join(root, '.claude', 'agents'), 'agent');
    reader.claudeSettings(join(root, '.claude', 'settings.json'), root);
    reader.claudeSettings(join(root, '.claude', 'settings.local.json'), root);
    for (const path of [join(root, '.mcp.json'), join(root, '.cursor', 'mcp.json')])
      reader.servers(reader.json(path)?.mcpServers, path, root);
    reader.servers(
      reader.json(join(root, '.vscode', 'mcp.json'))?.servers,
      join(root, '.vscode', 'mcp.json'),
      root,
    );
    reader.codexConfig(join(root, '.codex', 'config.toml'), root);
    reader.hooksFile(join(root, '.codex', 'hooks.json'), root);
    reader.hooksFile(join(root, '.cursor', 'hooks.json'), root);
  }
  for (const tool of reader.tools) {
    const label = `${tool.kind.replace('_', ' ')} ${tool.name} (${tool.path})`;
    if (tool.truncated)
      reader.notices.push(
        `Agent tools: ${label} is over the size limits, or links to a folder around it: part of it is not compared.`,
      );
    if (tool.unclear)
      reader.notices.push(
        `Agent tools: ${label} starts a package that could not be told from its command, so that package was not checked.`,
      );
  }
  return { tools: reader.tools, unreadable: reader.unreadable, notices: reader.notices, roots: reader.roots };
}
