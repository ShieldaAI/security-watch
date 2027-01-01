# Security Watch

Security Watch tells you when a newly published vulnerability or security story concerns
something you run, and who owns it. It is for a platform, operations or security team that wants
one watch over its applications, the products they run on and the services they use. It runs on
your own server or laptop as one process with a
SQLite file. There is no account, and your list of systems stays on your machine.

## Why

`npm audit`, OSV-Scanner and Dependabot check the packages in a repository's lockfile. They do not
cover:

- Software that is not in a lockfile: the database version you run, the operating system, a SaaS
  product, a firewall or VPN appliance.
- Security news. A story about an attack on something you use often appears before a CVE record,
  and sometimes no record is published.
- Where to look. An advisory names a package; the person who receives it still has to find which
  system uses it and who is responsible.

Security Watch keeps one list of what you run, from lockfiles, SBOMs and a file you write by hand.
It checks new advisories and security news against that list on a schedule and sends each match
with the system, owner and note you wrote, so the alert names the system and the person to contact.

## How it works

```text
your list                                  sources, read on a schedule
  lockfiles and SBOMs (12 ecosystems)        OSV, CISA KEV, EPSS, cve.now,
  systems.yaml: products, versions,          The Hacker News, Node.js, Python
  owners, notes                              and PHP feeds, any RSS or Atom feed
            \                                 /
             +------------ match ------------+
                             |
          alert: what is affected, how severe, the fix,
          and where to look (system, owner, note)
                             |
                  console, Slack or email
```

A package match uses its exact version against the advisory's ranges. A product or news match is
by name and stays "possibly affected, please check" until someone confirms it. An AI model can
be added to assess those; it cannot lower a source's severity or mark something safe
([AI providers](docs/providers.md)).

## Try it on one project

Node.js 24.10 or newer. In a project folder:

```sh
npx @shieldaai/security-watch@1.7.0 check
```

```text
Checked 2 packages (npm) from 1 file in …/demo-app against OSV, CISA KEV at 2026-11-29T15:14:38.074Z.
5 known vulnerabilities in installed versions:
- [critical] npm minimist 1.2.5: Prototype Pollution in minimist (GHSA-xvch-5gv4-984h, CVE-2021-44906)
  Fix: upgrade to 1.2.6. In: package-lock.json. https://osv.dev/vulnerability/GHSA-xvch-5gv4-984h
…
```

`check` is a one-off check, like `npm audit` but across 12 ecosystems, with CISA's
known-exploited entries marked. It stores nothing. It exits 1 when an installed version is
affected at `high` or above, and 2 when the check is incomplete. It can also check only what a
branch changed (`--base origin/main...`), one package, one advisory or an SBOM
([one-off checks](docs/agents.md)).

To give a coding agent only the instructions for these checks, without the plugin, use the separate
[skills](https://github.com/vercel-labs/skills) command:

```sh
npx skills add ShieldaAI/security-watch --skill security-watch
```

## Run the monitor

`start` runs the monitor, which keeps checking on a schedule (every 30 minutes in the setup `init`
writes). In the project folder:

```sh
npx @shieldaai/security-watch@1.7.0 init --project . --yes   # writes the config and an SBOM; sends nothing
npx @shieldaai/security-watch@1.7.0 doctor                   # checks the files
npx @shieldaai/security-watch@1.7.0 scan --dry-run           # one scan, prints what it would send
npx @shieldaai/security-watch@1.7.0 start                    # keeps running; alerts print in this terminal
```

`init` writes `security-watch.yaml`, `systems.yaml`, `.env.example` and the project's SBOM in
`sboms/`. Alerts go to the console until you add Slack or email: `init --notifications slack` (or
`email`), put `SLACK_WEBHOOK_URL` or `SMTP_URL` in `.env`, and pass `--credentials-file .env` to
each command. The first scan reads the last day of advisories that name your packages or
products; for a small project it usually takes under a minute, and it prints an upper estimate. Later
scans read only what changed. For a server, run `start` under your service manager or
[in Docker](docs/docker.md). [Set up the monitor](docs/setup.md) covers several projects,
systems written by hand, and which alerts are sent at once.

## What an alert looks like

An alert for a fictional test advisory, trimmed:

```text
[CRITICAL] express request smuggling (fictional test record)
System: web-shop / library:ee5130742729fbc72bd45978
Where to look: Web shop (owner: Dana, platform team) - runs on cluster eu-1, namespace shop
Affected item: npm express 4.21.2 - checkout API, repository acme/checkout, file package.json
Applicability: affected; source severity: critical; priority: critical
Fix: 4.22.0
```

`Where to look` and `Affected item` come from your own list.

## Add what is not in a lockfile

Write databases, operating systems, SaaS and appliances in the `systems.yaml` that `init` created
(the configuration already points at it):

```yaml
systems:
  - id: web-shop
    name: Web shop
    owner: Dana, platform team
    note: runs on cluster eu-1, namespace shop
    products:
      - name: PostgreSQL
        version: '16.4'
        note: managed database "shop-prod", owned by the data team
```

See [systems described by hand](docs/setup.md#describe-systems-by-hand) and
[library lists](docs/library-inventories.md).

## Watch what your coding agents load

Skills, plugins, MCP servers, hooks and editor extensions run with your rights and can change with
any update. List them, and see which commands they start:

```sh
npx @shieldaai/security-watch@1.7.0 agents
```

With `agent_tools` in the configuration (`init --agent-tools`), the monitor alerts when one is added
or changed, until you approve it. See [agent tools](docs/agent-tools.md).

## How teams use it

| Setup                                  | What you do                                                                                                                                                                                                                       | Guide                                                        |
| -------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------ |
| Try it                                 | `init` and `start` on a laptop, alerts in the terminal                                                                                                                                                                            | [Setup](docs/setup.md)                                       |
| One monitor for a team                 | Run it on a small server or with the Docker image and `compose.yaml`, alerts to Slack or email                                                                                                                                    | [Docker](docs/docker.md), [operations](docs/operations.md)   |
| Keep the list current                  | Each CI run sends a fresh SBOM to the monitor (GitHub Action `ShieldaAI/security-watch@v1.7.0`, or any pipeline with Node.js)                                                                                                     | [SBOMs and CI](docs/sbom.md)                                 |
| Coding agents                          | Install the [plugin](https://github.com/ShieldaAI/security-watch/tree/main/plugins/security-watch) in Claude Code, Codex or Antigravity, or add `npx --yes @shieldaai/security-watch@1.7.0 mcp /path/to/project` as an MCP server | [Agents](docs/agents.md)                                     |
| Next to Dependabot or Dependency-Track | Keep them for fix pull requests and portfolio views; Security Watch adds products, news and owners                                                                                                                                | [Comparison](docs/how-it-works.md#compared-with-other-tools) |

## What it does not do

- Open fix pull requests, or offer a web application, portfolio views or a policy editor. It can
  write a read-only [status page](docs/status-page.md).
- Judge a skill or plugin. It reports [what changed](docs/agent-tools.md), not whether it is safe.
- Check a product's version range automatically. Product and news matches need a person, or an
  optional AI assessment, to confirm.
- Prove that software is safe. An empty result can mean a missing version or an unsupported range.
- It has had no independent security audit. Read the [security policy and coverage limits](SECURITY.md)
  before relying on it.

## Privacy

Advisory sources receive package names and versions, and CVE IDs for EPSS. With `agent_tools` on,
or with the `agents` command, that includes the packages and editor extensions your agents use. Lockfiles, SBOMs,
notes, owners and system names stay on your machine, and there is no telemetry. A model provider,
Slack or email receive data only if you configure them. The full list is in
[what leaves your machine](docs/how-it-works.md#what-leaves-your-machine).

## Documentation

- [Set up the monitor](docs/setup.md) and the [configuration reference](docs/configuration.md)
- [One-off checks and AI agents](docs/agents.md)
- [SBOMs and CI](docs/sbom.md) and [library lists](docs/library-inventories.md)
- [Agent tools on a machine](docs/agent-tools.md) and the [status page](docs/status-page.md)
- [How it works](docs/how-it-works.md): sources, coverage, decisions, limits
- [Operations](docs/operations.md): commands, delivery, health, retention and backups
- [Docker](docs/docker.md), [AI providers](docs/providers.md), [temporary mitigations](docs/mitigations.md)
- [Compatibility](docs/compatibility.md), [changelog](CHANGELOG.md), [security policy](SECURITY.md),
  [contributing](CONTRIBUTING.md)

Related: [Agent Guard](https://github.com/ShieldaAI/agent-guard) limits what AI agents can do with
your tools and data.

Licensed under Apache-2.0.
