# Agent tools on a machine

Coding agents load skills, plugins, MCP servers, hooks and editor extensions from your home folder and from projects. They run with your rights, and an update can change what they do without asking. Security Watch can list them and tell you when one changes.

It is a watch, not a scanner: it says what is there, what it starts, what changed and whether a public list calls it malicious. It never says that a skill is safe.

## See what is there

```sh
npx @shieldaai/security-watch@1.7.0 agents
```

This prints how many skills, plugins, servers and extensions there are, the commands they start or may run without asking, and the packages that run their newest release each time. It needs no configuration and stores nothing. Files are read, never run.

| Option           | What it does                                                    |
| ---------------- | --------------------------------------------------------------- |
| `--project PATH` | Reads the agent configuration of a project too; may be repeated |
| `--offline`      | Makes no request: only lists                                    |
| `--json`         | Prints everything as JSON                                       |

It exits 1 for a known problem or a waiting change at `high` or above, 2 when the check is incomplete, and 0 otherwise.

## Be told when something changes

```sh
npx @shieldaai/security-watch@1.7.0 init --directory ./watch --agent-tools
npx @shieldaai/security-watch@1.7.0 start --config ./watch/security-watch.yaml
```

Or add this to an existing configuration:

```yaml
agent_tools:
  home: true # the home folder of the user the monitor runs as
  projects: [../my-app] # optional
  ignore_packages: ['@acme/*'] # never looked up, for private packages
```

The first scan records what is there as the starting point **without a review**. Look through `security-watch agents` once yourself. From then on:

| Change                                                                                           | Priority   |
| ------------------------------------------------------------------------------------------------ | ---------- |
| An editor extension on the OSV malware list                                                      | `critical` |
| A new tool that starts a command or contains a script                                            | `high`     |
| A new command, hook or server; another command line; a script changed under the same version     | `high`     |
| A new tool of text only, a new extension, changed text or variables, a new version with new code | `medium`   |
| An extension updated                                                                             | `low`      |
| A tool removed                                                                                   | no finding |

`high` and `critical` are sent at once, `medium` goes into the digest and `low` is only recorded. An update that starts nothing new counts one level lower for tools the vendor of the agent keeps up to date itself. By default the alerts go where library alerts go; `policy.agent_tools` changes that:

```yaml
policy:
  agent_tools: { levels: [high, critical], channels: [slack] }
```

The same skill installed for several agents is one alert. More than five changes found by one scan are one alert too.

### Approve a change

Each alert names the change. When you have looked at it:

```sh
npx @shieldaai/security-watch@1.7.0 agents approve cf30e10530980bed --config ./watch/security-watch.yaml
```

This accepts exactly the state the last scan saw: if the files changed again since, the next scan alerts again. `--all` accepts everything that waits, and is refused when the tools are no longer as the last scan saw them. Every approval is reported on the same channels, so an approval you did not make is visible.

## What is read

- **Claude Code**: skills, commands, sub-agents, installed plugins, MCP servers, and the parts of `settings.json` that run something (hooks, helper commands, the status line, variables, enabled plugins). Settings and servers an organization manages are read too. `CLAUDE_CONFIG_DIR` is followed.
- **Codex**: skills, plugins, `hooks.json`, and the MCP servers, hooks and `notify` of `config.toml`. `CODEX_HOME` is followed.
- **Cursor**: skills, commands, `mcp.json`, `hooks.json` and extensions.
- **VS Code**: the MCP servers in the user's `mcp.json`, and extensions by name and version.
- `~/.agents/skills`, and the same files in each listed project.

Links are followed. Local scripts that a hook or server starts are compared as well.

## What leaves the machine

- Names and versions of the npm and PyPI packages that agents start go to the advisory sources you have turned on, like any other package. For a package without an exact version, npm or PyPI is asked for its newest release. When a command does not make clear which package it runs, nothing is sent and a notice says that it was not checked.
- Identifiers and versions of editor extensions go to OSV when `sources.osv` is on.
- Alerts and the [status page](status-page.md) contain names of tools, paths, programs, hosts and variables, and the name of the machine.

Names of skills, plugins and servers are not sent to a source or a model. Values of arguments, variables and headers are never shown or stored: the database holds a keyed digest of each, which is enough to see that it changed.

## Limits

- Code that already runs as your user can change the monitor's database too, or approve its own change. The report of each approval makes that visible, not impossible.
- Something changed and changed back between two scans is not seen.
- A remote MCP server can change what it does without any change on your machine.
- `CLAUDE.md`, `AGENTS.md`, rules and permission lists are not watched.
- Inside a skill or plugin, Git's own files and the compiled files (`.pyc`) that stand beside their Python source are left out, because normal use changes them. Python runs such a file without comparing it with the source, so code planted there is not seen.
- Of the local scripts a hook or server starts, only the script itself is compared, not what it loads. One whose path contains a variable Security Watch does not know is not found.
- An item over 10,000 files or 64 MB is compared only up to there, and each scan says so.
- Extensions are compared by version, not by content. There is no public malware list for skills and plugins.
- Other agents (Gemini, Copilot, Windsurf and Claude Desktop, for example) are not read yet.
- The monitor has to run as the user whose tools it watches. In a container it sees none of them and reports that.
