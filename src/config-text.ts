/**
 * Readers for the text agents are configured with. The files may come from a project somebody else
 * wrote, so each one goes through its text once: no input makes it slow.
 */

type Table = Record<string, unknown>;
/** Without a prototype, so that a key such as `__proto__` is a key like any other. */
export const table = <T = unknown>(): Record<string, T> => Object.create(null) as Record<string, T>;

/** No agent nests its settings this deep; a file that does would exhaust the stack of what reads it. */
const MAX_NESTING = 64;
export function notTooDeep<T>(value: T): T {
  let level: unknown[] = [value];
  for (let depth = 0; level.length; depth++) {
    if (depth > MAX_NESTING) throw new Error('nested too deeply');
    level = level.flatMap((item) =>
      item && typeof item === 'object'
        ? Object.values(item).filter((part) => part && typeof part === 'object')
        : [],
    );
  }
  return value;
}

/** The end of the quoted text that starts at `start`: the index after the closing quote. */
function quotedEnd(text: string, start: number, escapes: boolean): number {
  const quote = text[start];
  for (let index = start + 1; index < text.length; index++) {
    if (escapes && text[index] === '\\') index++;
    else if (text[index] === quote) return index + 1;
  }
  return text.length;
}

/** JSON with comments and trailing commas, as VS Code and Cursor write it. */
export function parseJsonc(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    const out: string[] = [];
    let comma = false;
    for (let index = text.startsWith('\ufeff') ? 1 : 0; index < text.length;) {
      const char = text[index]!;
      if (/\s/.test(char)) {
        index++;
        continue;
      }
      if (char === '/' && text[index + 1] === '/') {
        const end = text.indexOf('\n', index);
        index = end < 0 ? text.length : end;
        continue;
      }
      if (char === '/' && text[index + 1] === '*') {
        const end = text.indexOf('*/', index + 2);
        index = end < 0 ? text.length : end + 2;
        continue;
      }
      if (comma && char !== '}' && char !== ']') out.push(',');
      comma = char === ',';
      const end =
        char === '"'
          ? quotedEnd(text, index, true)
          : /[\w.+-]/.test(char)
            ? index + /^[\w.+-]+/.exec(text.slice(index, index + 400))![0].length
            : index + 1;
      // A space keeps two values apart that had only a comment or a space between them.
      if (!comma) out.push(text.slice(index, end), ' ');
      index = end;
    }
    return JSON.parse(out.join(''));
  }
}

/** Between the commands of a shell line, where `;`, `|`, `&` or a line break stood. */
const NEXT_COMMAND = '\u0000';
/** The words of each command in a shell line, quotes removed. Good enough to name them; never run. */
export function shellCommands(line: string): string[][] {
  const words: string[] = [];
  const text = line.slice(0, 100_000);
  let word: string | undefined;
  const push = () => {
    if (word !== undefined) words.push(word.replaceAll(NEXT_COMMAND, ''));
    word = undefined;
  };
  for (let index = 0; index < text.length; index++) {
    const char = text[index]!;
    if (char === '"' || char === "'") {
      const end = quotedEnd(text, index, char === '"');
      const closed = text[end - 1] === char && end > index + 1;
      const inside = text.slice(index + 1, closed ? end - 1 : end);
      word = (word ?? '') + (char === '"' ? inside.replace(/\\(["\\$`])/g, '$1') : inside);
      index = end - 1;
    } else if (char === '\\' && index + 1 < text.length) {
      if (text[++index] !== '\n') word = (word ?? '') + text[index]!;
    } else if (/[;|&\n]/.test(char)) {
      push();
      words.push(NEXT_COMMAND);
    } else if (/\s/.test(char)) push();
    else word = (word ?? '') + char;
  }
  push();
  const commands: string[][] = [[]];
  for (const item of words)
    if (item === NEXT_COMMAND) commands.push([]);
    else commands.at(-1)!.push(item);
  return commands.filter((command) => command.length);
}

/**
 * A TOML document: tables, lists of tables, strings, lists and inline tables. Numbers, dates and
 * booleans are returned as their text. Throws for a document it cannot follow.
 */
export function parseToml(text: string): Table {
  let index = text.startsWith('\ufeff') ? 1 : 0;
  const fail = (): never => {
    throw new Error('it is not valid TOML');
  };
  const skip = (lines: boolean) => {
    while (index < text.length) {
      const char = text[index]!;
      if (char === '#') {
        const end = text.indexOf('\n', index);
        index = end < 0 ? text.length : end;
      } else if (char === ' ' || char === '\t' || char === '\r' || (lines && char === '\n')) index++;
      else break;
    }
  };
  const string = (): string => {
    const quote = text[index]!;
    const triple = quote.repeat(3);
    let raw: string;
    if (text.startsWith(triple, index)) {
      let end = index + 3;
      while (end < text.length && !text.startsWith(triple, end))
        end += quote === '"' && text[end] === '\\' ? 2 : 1;
      if (end >= text.length) fail();
      while (text[end + 3] === quote) end++;
      raw = text.slice(index + 3, end).replace(/^\r?\n/, '');
      index = end + 3;
    } else {
      const end = quotedEnd(text, index, quote === '"');
      raw = text.slice(index + 1, end - 1);
      if (end - index < 2 || text[end - 1] !== quote || raw.includes('\n')) fail();
      index = end;
    }
    if (quote === "'") return raw;
    return raw.replace(
      /\\(?:u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|(\s+)|(.))/g,
      (_all, short?: string, long?: string, space?: string, one?: string) => {
        const code = short ?? long;
        if (code) {
          const point = parseInt(code, 16);
          return point <= 0x10ffff ? String.fromCodePoint(point) : '\ufffd';
        }
        if (space) return '';
        return { b: '\b', t: '\t', n: '\n', f: '\f', r: '\r', e: '\u001b' }[one!] ?? one!;
      },
    );
  };
  const name = (): string[] => {
    const parts: string[] = [];
    for (;;) {
      skip(false);
      if (text[index] === '"' || text[index] === "'") parts.push(string());
      else {
        const start = index;
        while (index < text.length && /[\w-]/.test(text[index]!)) index++;
        if (index === start) fail();
        parts.push(text.slice(start, index));
      }
      skip(false);
      if (text[index] !== '.') return parts;
      index++;
    }
  };
  const open = (from: Table, parts: readonly string[]): Table => {
    let at = from;
    for (const part of parts) {
      const next = (at[part] ??= table());
      const inside: unknown = Array.isArray(next) ? next.at(-1) : next;
      if (!inside || typeof inside !== 'object' || Array.isArray(inside)) return fail();
      at = inside as Table;
    }
    return at;
  };
  const assign = (into: Table, depth: number) => {
    const parts = name();
    if (text[index++] !== '=') fail();
    skip(false);
    const parent = open(into, parts.slice(0, -1));
    if (Object.hasOwn(parent, parts.at(-1)!)) fail();
    parent[parts.at(-1)!] = value(depth + 1);
  };
  const value = (depth: number): unknown => {
    if (depth > 50) fail();
    const char = text[index];
    if (char === '"' || char === "'") return string();
    if (char === '[' || char === '{') {
      const list: unknown[] = [];
      const inline = table();
      const close = char === '[' ? ']' : '}';
      index++;
      for (;;) {
        skip(true);
        if (text[index] === close) break;
        if (char === '[') list.push(value(depth + 1));
        else assign(inline, depth);
        skip(true);
        if (text[index] === ',') index++;
        else if (text[index] !== close) fail();
      }
      index++;
      return char === '[' ? list : inline;
    }
    const start = index;
    while (index < text.length && !/[,\]}#\n]/.test(text[index]!)) index++;
    return text.slice(start, index).trim() || fail();
  };
  const root = table();
  let current = root;
  for (;;) {
    skip(true);
    if (index >= text.length) return root;
    if (text[index] === '[') {
      const list = text[index + 1] === '[';
      index += list ? 2 : 1;
      const parts = name();
      if (!text.startsWith(list ? ']]' : ']', index)) fail();
      index += list ? 2 : 1;
      if (list) {
        const parent = open(root, parts.slice(0, -1));
        const items = (parent[parts.at(-1)!] ??= []);
        if (!Array.isArray(items)) return fail();
        items.push((current = table()));
      } else current = open(root, parts);
    } else assign(current, 0);
    skip(false);
    if (index < text.length && text[index] !== '\n') fail();
  }
}
