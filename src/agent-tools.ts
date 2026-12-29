import { createHmac } from 'node:crypto';
import { type Dirent, lstatSync, readdirSync, readFileSync, readlinkSync, statSync } from 'node:fs';
import { basename, extname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { valid as validVersion } from 'semver';
import { valid as validPython } from '@renovatebot/pep440';
import { parse as parseYaml } from 'yaml';
import { parseJsonc, parseToml, shellCommands, table } from './config-text.js';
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
const SCRIPT =
  /\.(?:sh|bash|zsh|fish|py|js|mjs|cjs|ts|mts|cts|rb|pl|php|lua|ps1|psm1|bat|cmd|applescript|scpt|exe|dll|so|dylib|node|jar|wasm|pyc)$/i;
const TEXT = /\.(?:md|mdc|txt|json|jsonc|ya?ml|toml|sh|bash|zsh|py|js|mjs|cjs|ts|rb|ps1|html?)$|^[^.]+$/i;
/** Written by tools while they work, not by whoever publishes the item. */
const SKIPPED = new Set(['.git', '__pycache__', '.DS_Store']);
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
    if (/^[A-Za-z_]\w*=/.test(rest[0] ?? '')) rest = rest.slice(1);
    else if (['env', 'exec', 'nohup', 'command', 'time', 'sudo'].includes(programName(rest[0] ?? '')))
      rest = rest.slice(
        1 +
          Math.max(
            0,
            rest.slice(1).findIndex((word) => !word.startsWith('-')),
          ),
      );
    else return rest;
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

/** The registry package a command downloads and runs, for the package runners agents are set up with. */
export function runnerPackage(words: readonly string[]): AgentToolPackage | undefined {
  let rest = started(words);
  const program = () => programName(rest[0] ?? '');
  if (program() === 'cmd' && /^\/c$/i.test(rest[1] ?? '')) rest = started(rest.slice(2));
  const name = program();
  let ecosystem: 'npm' | 'PyPI';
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
  else if (name === 'pipx' && rest[1] === 'run') [ecosystem, rest] = ['PyPI', rest.slice(2)];
  else return undefined;
  const from = ecosystem === 'npm' ? ['-p', '--package'] : ['--from', '--spec'];
  const valued =
    ecosystem === 'npm'
      ? ['-c', '--call', '--registry', '--cache', '-w', '--workspace']
      : ['-p', '--python', '--with', '--index-url', '-i', '--index', '--default-index', '--extra-index-url'];
  for (let index = 0; index < rest.length; index++) {
    const word = rest[index]!;
    if (from.includes(word)) return packageOf(ecosystem, rest[index + 1] ?? '');
    const inline = from.find((flag) => word.startsWith(`${flag}=`));
    if (inline) return packageOf(ecosystem, word.slice(inline.length + 1));
    if (valued.includes(word)) index++;
    else if (word !== '--' && !word.startsWith('-')) return packageOf(ecosystem, word);
  }
  return undefined;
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
  readonly #home: string | undefined;
  readonly #key: string;

  constructor(options: AgentToolsOptions) {
    this.#home = options.home;
    this.#key = options.key;
  }

  mac(value: string | Buffer): string {
    return createHmac('sha256', this.#key).update(value).digest('hex').slice(0, 24);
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
  folder(path: string): Dirent[] {
    try {
      return readdirSync(path, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1));
    } catch {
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
  json(path: string): Json | undefined {
    // Claude Code rewrites its state file often; a reading in the middle of that is tried once more.
    for (const last of [false, true]) {
      const text = this.text(path);
      if (text === undefined || !text.trim()) return undefined;
      try {
        return object(parseJsonc(text)) ?? {};
      } catch {
        // The parser's message can quote the file, which may hold a token.
        if (last) this.failed(path, 'it is not valid JSON');
      }
    }
    return undefined;
  }
  failed(path: string, reason: string): void {
    this.unreadable.push({ source: this.shown(path), message: `${this.shown(path)}: ${reason}.` });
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
    tool.key = `${kind}:${tool.source}:${singleLine(identity, 300)}`;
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
  /** A command: labelled by program, package and number of arguments, and the local files it starts. */
  command(
    tool: AgentTool,
    prefix: string,
    command: string,
    args: readonly string[] | undefined,
    base: string,
  ) {
    const commands = (args ? [[command, ...args]] : shellCommands(command)).flatMap((words) =>
      unwrapped(words),
    );
    const programs: string[] = [];
    let count = 0;
    for (const words of commands) {
      const found = runnerPackage(words);
      if (found && !tool.packages.some((item) => stableJson(item) === stableJson(found))) {
        if (tool.packages.length < MAX_PACKAGES) tool.packages.push(found);
        else tool.truncated = true;
      }
      const program =
        programName(words[0]!)
          .replace(/[^\w.+-]/g, '')
          .slice(0, 40) || 'command';
      programs.push(`${program}${found ? ` ${packageLabel(found)}` : ''}`);
      count += words.length - 1;
    }
    const named = [...new Set(programs)];
    this.run(
      tool,
      `${prefix}${named.slice(0, 5).join(', ') || 'command'}${named.length > 5 ? ' and others' : ''}${count ? ` (${count} argument${count === 1 ? '' : 's'})` : ''}`,
      [command, args ?? null],
    );
    let files = 0;
    for (const words of commands)
      for (const [index, word] of words.entries())
        if (files++ < 500) this.localFile(tool, word, base, index === 0);
  }
  /** A script of the user's that a command starts can change without any change to the settings. */
  localFile(tool: AgentTool, word: string, base: string, program: boolean): void {
    if (!word || word.length > 1000 || word.startsWith('-') || !/[\\/.]/.test(word)) return;
    let path = word
      .replace(/^~(?=[\\/])/, this.#home ?? '~')
      .replace(/\$\{?HOME\}?/g, this.#home ?? '~')
      .replace(/\$\{?(?:CLAUDE_PROJECT_DIR|CLAUDE_PLUGIN_ROOT|PLUGIN_ROOT|workspaceFolder)\}?/g, base);
    if (path.includes('$')) return;
    path = resolve(base, path);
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
  variables(tool: AgentTool, prefix: string, values: unknown): void {
    for (const [name, value] of Object.entries(object(values) ?? {})) {
      const label = `${prefix} ${show(name, 60)}`;
      if (prefix === 'variable' && RISKY_VARIABLE.test(name)) this.run(tool, label, value);
      else this.put(tool.settings, label, this.mac(stableJson(value)));
    }
  }
  server(tool: AgentTool, prefix: string, value: unknown, base: string): void {
    const server = object(value);
    if (!server) return this.run(tool, `${prefix}settings`, value);
    const address = [server.url, server.serverUrl, server.httpUrl].find((item) => typeof item === 'string');
    const before = Object.keys(tool.runs).length;
    if (typeof server.command === 'string')
      this.command(tool, prefix, server.command, strings(server.args), base);
    else if (Array.isArray(server.command))
      this.command(tool, prefix, strings(server.command)[0] ?? '', strings(server.command).slice(1), base);
    if (address) {
      let host = 'an address';
      try {
        host = new URL(address as string).hostname;
      } catch {
        // The label stays general; the digest covers the whole value.
      }
      this.run(tool, `${prefix}connects to ${host}`, address);
    }
    if (typeof server.headersHelper === 'string')
      this.command(tool, `${prefix}headers from `, server.headersHelper, undefined, base);
    if (Object.keys(tool.runs).length === before) this.run(tool, `${prefix}settings`, server);
    this.variables(tool, 'variable', server.env);
    this.variables(tool, 'header', server.headers ?? server.http_headers);
  }
  servers(values: unknown, source: string, base: string): void {
    for (const [name, value] of Object.entries(object(values) ?? {})) {
      const tool = this.blank('mcp_server', name, source, source);
      this.server(tool, '', value, base);
      this.add(tool, `${base === source ? '' : this.shown(base)}:${name}`);
    }
  }
  /** Every command below a `hooks` value, whatever the agent's nesting: event names are kept as labels. */
  hooks(tool: AgentTool, value: unknown, base: string, event = '', depth = 0): void {
    if (depth > 8) return;
    if (Array.isArray(value)) {
      for (const item of value) this.hooks(tool, item, base, event, depth + 1);
      return;
    }
    const entry = object(value);
    if (!entry) return;
    if (typeof entry.command === 'string')
      this.command(tool, `hook ${show(event || 'command', 40)}: `, entry.command, undefined, base);
    else if (typeof entry.url === 'string' || typeof entry.prompt === 'string')
      this.run(
        tool,
        `hook ${show(event || 'request', 40)}: ${typeof entry.url === 'string' ? 'request' : 'prompt'}`,
        entry,
      );
    for (const [name, item] of Object.entries(entry))
      if (item && typeof item === 'object')
        this.hooks(tool, item, base, depth === 0 || !event ? name : event, depth + 1);
  }
  /** What a skill, command or sub-agent file starts by itself or is allowed to run without a question. */
  markdown(tool: AgentTool, text: string, prefix: string, base: string): void {
    const front = /^\ufeff?---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/.exec(text)?.[1];
    if (front) {
      let fields: Json | undefined;
      try {
        if (front.length <= 64_000)
          fields = object(parseYaml(front, { maxAliasCount: 0, logLevel: 'silent' }));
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
    for (const match of text.matchAll(/(?:^|[\s(])!`([^`\n]+)`|^[ \t]*```![ \t]*\r?\n([\s\S]*?)^[ \t]*```/gm))
      this.command(tool, `${prefix}inline command `, match[1] ?? match[2] ?? '', undefined, base);
  }

  /** Digests every file of an item's folder and reads what its known files start. */
  contents(tool: AgentTool, root: string): void {
    let files = 0;
    let bytes = 0;
    const visit = (folder: string, prefix: string, depth: number): void => {
      for (const entry of this.folder(folder)) {
        if (SKIPPED.has(entry.name)) continue;
        const path = join(folder, entry.name);
        const name = prefix ? `${prefix}/${entry.name}` : entry.name;
        if (entry.isDirectory()) {
          if (depth >= MAX_DEPTH) tool.truncated = true;
          else visit(path, name, depth + 1);
          continue;
        }
        if (++files > MAX_FILES || bytes > MAX_BYTES) {
          tool.truncated = true;
          return;
        }
        const record = (digest: string) => this.put(tool.files, name, digest, 300, MAX_FILES);
        try {
          if (entry.isSymbolicLink()) {
            record(this.mac(`link:${readlinkSync(path)}`));
            continue;
          }
          const stat = lstatSync(path);
          // A pipe or a device is not content, and reading one could wait forever.
          if (!stat.isFile()) continue;
          bytes += stat.size;
          if (stat.size > MAX_BYTES) {
            record(this.mac(`size:${stat.size}`));
            tool.truncated = true;
            continue;
          }
          const content = readFileSync(path);
          const label = record(this.mac(content));
          if (
            SCRIPT.test(entry.name) ||
            content.subarray(0, 2).toString('latin1') === '#!' ||
            (process.platform !== 'win32' && stat.mode & 0o111 && !extname(entry.name))
          )
            tool.scripts.push(label);
          if (content.length <= MAX_TEXT_BYTES && TEXT.test(entry.name))
            this.known(tool, name, entry.name, content.toString('utf8'), root);
        } catch {
          record(this.mac('unreadable'));
        }
      }
    };
    visit(root, '', 0);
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
      value = object(parseJsonc(text));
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
    if (value.hooks !== undefined && typeof value.hooks !== 'string') this.hooks(tool, value.hooks, root);
    if (name === 'plugin.json' && !tool.version && typeof value.version === 'string')
      tool.version = show(value.version, 60);
  }

  /** Every folder with a SKILL.md below `root`, at most four levels down. */
  skills(root: string, managed: (path: string) => boolean = () => false): void {
    const visit = (folder: string, depth: number): void => {
      for (const entry of this.folder(folder)) {
        const path = join(folder, entry.name);
        if (SKIPPED.has(entry.name) || entry.name === 'node_modules') continue;
        if (!entry.isDirectory() && !(entry.isSymbolicLink() && this.isFolder(path))) continue;
        if (this.exists(join(path, 'SKILL.md'))) {
          const tool = this.blank('skill', entry.name, path, root);
          if (managed(path)) tool.managed = true;
          this.contents(tool, path);
          this.add(tool, relative(root, path));
        } else if (depth < 4 && !entry.isSymbolicLink()) visit(path, depth + 1);
      }
    };
    visit(root, 1);
  }
  /** Markdown commands and sub-agents, one item per file. */
  documents(root: string, kind: 'command' | 'agent', depth = 0): void {
    for (const entry of this.folder(root)) {
      const path = join(root, entry.name);
      if (entry.isDirectory() && depth < 4) this.documents(path, kind, depth + 1);
      if (!entry.name.endsWith('.md') || !this.exists(path) || this.isFolder(path)) continue;
      const text = this.text(path);
      if (text === undefined) continue;
      const tool = this.blank(kind, entry.name.slice(0, -3), path, root);
      tool.files[show(entry.name)] = this.mac(text);
      this.markdown(tool, text, '', root);
      this.add(tool);
    }
  }
  /** Claude Code settings, for what they start: hooks, helper commands and variables. */
  claudeSettings(path: string, base: string): void {
    const settings = this.json(path);
    if (!settings) return;
    const tool = this.blank('settings', basename(path), path, path);
    this.hooks(tool, settings.hooks, base);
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
      config = parseToml(text);
    } catch {
      this.failed(path, 'it is not valid TOML');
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
  /** Plugin folders below `root`, found by their manifest. Of several versions the newest one counts. */
  pluginFolders(root: string, manifest: string, managed: (parts: string[]) => boolean): void {
    const found = new Map<string, { path: string; time: number; parts: string[] }>();
    const visit = (folder: string, parts: string[]): void => {
      for (const entry of this.folder(folder)) {
        const path = join(folder, entry.name);
        if (!entry.isDirectory() || entry.name.startsWith('.')) continue;
        const inside = [...parts, entry.name];
        const file = join(path, manifest, 'plugin.json');
        if (this.exists(file)) {
          // marketplace/plugin/version: the version is not part of the plugin's identity.
          const identity = inside.slice(0, Math.max(2, inside.length - 1)).join('/');
          const time = statSync(file).mtimeMs;
          if ((found.get(identity)?.time ?? -1) < time) found.set(identity, { path, time, parts: inside });
        } else if (parts.length < 3) visit(path, inside);
      }
    };
    visit(root, []);
    for (const [identity, { path, parts }] of found) {
      const name = parts.length > 2 ? parts[1]! : parts.at(-1)!;
      this.plugin(name, path, root, managed(parts) ? { managed: true } : {}, identity);
    }
  }
  extensions(root: string, editor: string): void {
    const listed = new Set<string>();
    try {
      const entries = JSON.parse(readFileSync(join(root, 'extensions.json'), 'utf8')) as Json[];
      for (const entry of entries)
        if (typeof entry.relativeLocation === 'string') listed.add(entry.relativeLocation);
    } catch {
      // Without the editor's own list every extension folder counts.
    }
    for (const entry of this.folder(root)) {
      if (entry.name.startsWith('.') || (listed.size && !listed.has(entry.name))) continue;
      const manifest = join(root, entry.name, 'package.json');
      if (!this.exists(manifest)) continue;
      const value = this.json(manifest);
      if (typeof value?.name !== 'string' || typeof value.publisher !== 'string') continue;
      const tool = this.blank('extension', `${value.publisher}.${value.name}`, join(root, entry.name), root);
      if (typeof value.version === 'string') tool.version = show(value.version, 60);
      tool.settings.editor = editor;
      this.add(tool, tool.name.toLowerCase());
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

    reader.skills(join(claude, 'skills'), (path) => path.includes(`${sep}synced${sep}`));
    reader.documents(join(claude, 'commands'), 'command');
    reader.documents(join(claude, 'agents'), 'agent');
    reader.claudeSettings(join(claude, 'settings.json'), home);
    reader.claudeSettings(join(claude, 'settings.local.json'), home);
    for (const folder of ['/Library/Application Support/ClaudeCode', '/etc/claude-code'])
      reader.claudeSettings(join(folder, 'managed-settings.json'), home);
    const statePath = env.CLAUDE_CONFIG_DIR ? join(claude, '.claude.json') : join(home, '.claude.json');
    const state = reader.json(statePath);
    reader.servers(state?.mcpServers, statePath, statePath);
    for (const [project, value] of Object.entries(object(state?.projects) ?? {}))
      reader.servers(object(value)?.mcpServers, statePath, project);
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

    reader.skills(join(codex, 'skills'), (path) => path.includes(`${sep}.system${sep}`));
    reader.codexConfig(join(codex, 'config.toml'), home);
    reader.hooksFile(join(codex, 'hooks.json'), home);
    reader.pluginFolders(join(codex, 'plugins', 'cache'), '.codex-plugin', (parts) =>
      parts[0]!.startsWith('openai-'),
    );

    reader.skills(join(agents, 'skills'));
    reader.skills(join(cursor, 'skills'));
    reader.documents(join(cursor, 'commands'), 'command');
    reader.servers(
      reader.json(join(cursor, 'mcp.json'))?.mcpServers,
      join(cursor, 'mcp.json'),
      join(cursor, 'mcp.json'),
    );
    reader.hooksFile(join(cursor, 'hooks.json'), home);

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
  for (const tool of reader.tools)
    if (tool.truncated)
      reader.notices.push(
        `${tool.kind} ${tool.name} (${tool.path}) is over the size limits: part of it is not compared.`,
      );
  return { tools: reader.tools, unreadable: reader.unreadable, notices: reader.notices, roots: reader.roots };
}
