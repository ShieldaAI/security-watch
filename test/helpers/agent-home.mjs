import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

/** A home folder made of the given files; objects are written as JSON. */
export function agentHome(t, files = {}) {
  const home = mkdtempSync(join(tmpdir(), 'watch-agents-'));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const write = (path, content) => {
    mkdirSync(dirname(join(home, path)), { recursive: true });
    writeFileSync(join(home, path), typeof content === 'string' ? content : JSON.stringify(content));
  };
  for (const [path, content] of Object.entries(files)) write(path, content);
  return { home, write };
}
export const skill = (body = 'Do the thing.', front = '') =>
  `---\nname: demo\ndescription: A demo\n${front}---\n${body}\n`;
