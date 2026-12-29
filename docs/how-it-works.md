# How Security Watch works

- [Why it runs continuously](#why-it-runs-continuously)
- [Features](#features)
- [Coverage](#coverage)
- [How decisions work](#how-decisions-work)
- [What each release added](#what-each-release-added)
- [Limits](#limits)

## Why it runs continuously

There is far more security news than anyone can read, and most of it has nothing to do with you. Security Watch does that reading for you. You choose how often it runs and how far back it looks, you set which findings alert at once and which wait for a digest, and you add context about your systems. It then sends alerts with the evidence and a pointer to the affected system.

- **Problems can be used by attackers within hours.** A check that runs once a day, or once a week in a build pipeline, leaves most of that day uncovered. In the starter setup Security Watch checks every 30 minutes, and it catches up by itself after downtime.
- **The CVE entry often arrives later.** A vulnerability is often discussed in vendor announcements and security news before a complete CVE record with affected versions exists. Security Watch reads the news as well as the advisory databases, and raises a "possibly affected, please check" finding when a story names something on your list. It does not promise to be first; this project has not measured how often a story comes before the CVE.
- **A list that was correct last month is not enough.** A library you already use can become vulnerable tomorrow without any change on your side. The check has to run continuously against the versions you run today, so keep your list current: let your CI pipeline send a fresh SBOM on every merge. In the starter setup Security Watch warns when the list has not been updated for a week.
- **Knowing the library is not knowing the place.** "lodash is vulnerable" does not tell anyone which service, repository or team has to act. Every system and library on your list can carry a short note, and the alert repeats that note.

## Features

- One-off checks and AI agents: `security-watch check` for a project, a git change, a package or an advisory, and an [MCP server and plugin](agents.md) with the same checks for coding agents, including OSV malicious-package records.
- Inventories from your code: `security-watch sbom` and `init --project` read the lockfiles and manifests of 12 ecosystems and write a CycloneDX SBOM; an SBOM folder turns every SBOM your pipelines deliver into a monitored system. A [GitHub Action](sbom.md#github-actions) and a one-line command for other CI are included. Hand-written YAML/JSON inventories and library lists still work. Names alone are accepted; exact installed versions improve applicability checks.
- cve.now CVE updates and npm stack checks, plus The Hacker News security articles. Optional sources include OSV, GitHub, CISA KEV, FIRST EPSS, SecurityContext (exploit signals and VulnCheck's known exploited list), official Node.js/Python/PHP feeds and other RSS/Atom feeds. `init` turns on OSV, KEV and EPSS for package inventories.
- Structured library checks without AI, with optional AI analysis to distinguish new vulnerabilities, updates to known vulnerabilities and general system news. Each finding records source severity, applicability and contextual priority separately.
- Separate alert thresholds for libraries, products and news, plus review digests and configurable overrides for potentially critical findings, known exploitation and malware.
- Console output, Slack incoming webhooks and SMTP email, backed by a SQLite delivery queue. An email is retried automatically only when it provably never left. A Slack message is retried when Slack answers HTTP 429 or 5xx or the connection fails before the request is sent; in rare cases Slack may have posted a message it answered 5xx for. Any other uncertain delivery is recorded for manual review and retry.
- Per-source coverage receipts, bounded CycloneDX and SPDX import (output of Trivy, Syft, cdxgen and GitHub's dependency graph) with package URLs and dependency relationships, and inventory drift reports. Optional artifact kinds cover MCP servers/clients, plugins, skills and models; signature, attestation and remediation lifecycle fields record operator-supplied evidence. They do not perform verification or close findings. See [deployment evidence](configuration.md#agent-deployment-evidence-sboms-and-drift).
- [Temporary mitigations](mitigations.md): `shield-candidates` lists critical and exploited findings with what someone writing a runtime shield, a blocking policy or a firewall rule needs (fix commits and patch links, installed and fixed versions, weakness types, public exploit code) and says what is still missing; news alone is never enough. Alerts can say how many hosts a mitigation covers, read from files your tools write ([Shirudo](shirudo.md) or a generic format). `vex` writes OpenVEX for scanners such as Trivy and Grype. Mitigations are shown only: they never lower a priority or close a finding.
- Finding history, revision-bound AI dismissal review, acknowledgement, suppression with an expiry, source checkpoints and model budgets. Optional external heartbeats, bounded retention and verified backups support ongoing operation ([operations](operations.md)).

## Coverage

| Inventory item                         | Coverage                                                                                                                                    |
| -------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| npm package with an exact version      | Match supported affected ranges or verified OSV query results; preserve uncertainty and conflicting sources                                 |
| PyPI package with a final release      | Match the documented PEP 440 final-release subset; other forms remain unknown                                                               |
| Library in another supported ecosystem | Exact positive OSV query or explicitly listed affected version; unsupported version ranges remain unknown                                   |
| Library without an installed version   | Discover advisory candidates by package identity; applicability remains unknown                                                             |
| Lockfiles and SBOMs                    | Import resolved transitive, development and optional dependency metadata; no installation or lifecycle scripts                              |
| Product, OS, database or SaaS name     | Whole-name/keyword candidates plus AI news/impact assessment; **no general product-version, vendor-backport or SaaS configuration adapter** |
| Unknown or stale version               | Review required; never infer safety from missing evidence                                                                                   |

`affected` means the declared package and installed version match supported advisory evidence. npm and the documented PyPI final-release subset support version-range exclusion; other ecosystems use exact positive OSV query results or explicitly listed affected versions. A missing version or empty search establishes neither affectedness nor safety. Lockfiles describe dependencies; you still need to verify what is deployed and reachable.

## How decisions work

1. Collect cve.now responses and The Hacker News articles within configured size and request limits. Preserve source revisions and group advisories that share verified aliases. News mentioning several existing advisories adds context to each finding separately.
2. Compare each deployment's library identity and declared version. npm and the PyPI final-release subset support range checks; other ecosystems require exact positive evidence. Generic product matches remain uncertain. Stale inventory cannot support a safe conclusion.
3. Ask the configured model to classify matched system news and assess the claimed impact on the declared deployment, using article evidence and version context. General news about a system is distinguished from a new vulnerability or an update to a known one. If configured, a second model reviews every news analysis and any critical, exploited, uncertain or conflicting finding. Disagreements remain visible.
4. Apply the category's notification policy. AI cannot reduce priority below the source severity or suppress a critical library/product finding. News with an advisory identifier and an exact installed package mention uses library policy even before structured advisory data arrives.
5. Commit finding changes and notification jobs together. Deliver meaningful changes without treating cosmetic article wording or AI phrasing as new events.

With the default rules, libraries select critical severity and products/news select high or critical. Unknown/conflicting potentially critical findings notify immediately when `urgent_unknown` is enabled, except a version exclusion that is `unknown` only because its advisory evidence is out of date: that goes to the review digest, and the source's health finding reports the outage. Lower-priority uncertainty goes to a review digest. Known-exploitation and malicious-package overrides are separately configurable. A category with no channels sends nothing, including overrides.

AI dismissals require local review by default (`policy.ai_dismissals: review`). Both general-news and model-only `not_affected` conclusions enter a durable queue, even without notification channels. Use `reviews` to inspect items and `review FINDING_ID --revision N --disposition dismiss|investigate --reviewer NAME --reason TEXT` to record a local decision. `record` explicitly opts out; the legacy boolean is normalized as documented in [configuration](configuration.md#reviewing-ai-dismissals-locally).

For system news, the model records `new_vulnerability`, `known_vulnerability_update`, `general_news` or `unknown`, alongside its assessment of system impact. General coverage and supported model-only exclusions require review before dismissal; uncertain analysis goes to the review digest. A vulnerability that the model believes affects the system follows your severity policy. These rules also cover product articles linked to collected CVEs. Critical-source severity, configured exploitation overrides and deterministic library matches still take precedence. See [model configuration](configuration.md#model-configuration) for evidence and version requirements.

General-news classifications remain in history after a story leaves RSS. Changes to the article, inventory or model settings trigger reassessment. Affected or excluded impact claims require fresh evidence.

Models cannot run tools, change recipients, edit version ranges or establish that a dependency is safe. Model outages and exhausted budgets retain deterministic results and create monitoring-health findings. There is no automatic provider fallback.

## What each release added

- **1.6** adds SecurityContext: exploit signals shown with a finding, and VulnCheck's known exploited list as exploitation evidence, for CVE identifiers only.
- **1.5** makes the first run shorter: cve.now is read through its incremental list of changes (no more failed first polls), `init` turns on OSV for package inventories and CISA KEV and EPSS for every inventory, and sends alerts to the console by default; `doctor` and `scan --dry-run` print readable text (`--json` for machines); an optional `CVE_NOW_API_KEY` is sent to cve.now; `--help` groups the commands and hides the evaluation commands behind `--help --all`.
- **1.4** answers in one command what the monitor answers over time (`security-watch check`: a project, a change since a git commit, a package, an advisory), gives AI coding agents the same checks through an [MCP server and a plugin](agents.md), and is published as a signed container image (`ghcr.io/shieldaai/security-watch`). 1.4.1 gives one finding and one alert for a package listed more than once in one system.
- **1.3** added `shield-candidates`, mitigation status, [Shirudo](shirudo.md) and OpenVEX.
- **1.2** read scores and exploitation reports from news and added EPSS.
- **1.1** added SBOM generation, an SBOM folder for pipelines, SPDX import and a GitHub Action.

The [changelog](../CHANGELOG.md) has the details, and the [compatibility policy](compatibility.md) says what stays stable.

## Compared with other tools

| Tool                         | What it does                                                                                                                                                                                                        |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `npm audit`, OSV-Scanner     | Check lockfiles (OSV-Scanner also SBOMs and container images) against an advisory database when you run them. `security-watch check` is the same kind of check.                                                     |
| Dependabot alerts            | GitHub feature. Reads the dependency files of each repository hosted on GitHub, alerts on GitHub Advisory Database entries. Dependabot security updates can open pull requests with fixes.                          |
| OWASP Dependency-Track       | Self-hosted SBOM platform with an API server, web interface and database. Analyzes a portfolio of SBOMs against several vulnerability sources, with policies and notifications (Slack, email, webhooks and others). |
| Security Watch (the monitor) | One process and a SQLite file. Watches SBOMs and lockfiles, and also products you list by name and version, against advisories and security news. Alerts to the console, Slack or email.                            |

What Security Watch has that you may want:

- It watches things that are not in a lockfile: products, SaaS and infrastructure you list by name and version.
- It reads security news, not only advisory records.
- Each alert repeats your owner and note for the affected system and library, so it says where to look.
- `check` marks CISA known-exploited entries, and with `--securitycontext` also VulnCheck's.
- An [MCP server and plugin](agents.md) give coding agents the same checks.
- No account, no hosted service, no separate database server.

What it does not have: fix pull requests, a web interface, portfolio views or a policy editor. If you need those, use Dependabot or Dependency-Track; either can run alongside Security Watch.

## What leaves your machine

What leaves your machine:

- cve.now receives npm package names and exact versions. OSV, when on, receives package ecosystems, names and versions. `check` and the MCP server send the same to OSV and nothing to cve.now.
- FIRST receives CVE identifiers when EPSS is on, and SecurityContext (api.securitycontext.com) when `sources.securitycontext` is on.
- The CISA KEV catalog and the news feeds are downloaded with ordinary requests.
- With `agent_tools` on, and with the `agents` command, the npm and PyPI packages your agents start are checked like any other; npm or PyPI is asked for the newest release of those without an exact version, and OSV receives identifiers and versions of editor extensions. See [agent tools](agent-tools.md#what-leaves-the-machine).
- Nothing else, unless you configure a model provider, Slack, email or a heartbeat. A model receives matched package and product names and versions plus selected evidence; Slack and email receive the alerts.

Lockfiles, SBOMs, notes, owners and system names are not uploaded to advisory sources or models. There is no telemetry. Findings, evidence and history are stored in a local SQLite file; protect it, the configuration and `.env` as operational data.

Security Watch has no independent security audit. An empty result does not prove that software is safe: missing versions, unsupported version ranges and products stay uncertain. Read the [security policy and coverage limits](../SECURITY.md) before relying on it.

## Limits

This release has no automatic patching, shell execution from news, hosted dashboard, Slack action buttons, VEX import, operating-system package matching, distributed workers or independent security audit. CVSS v3.0/v3.1 vectors and supplied severity labels/scores are supported. OSV and GitHub also support [CVSS v4 base-vector scoring](cvss-v4-support.md), with explicit base projection and unsupported-vector diagnostics. Product backports, reachability and exploit prerequisites require human/vendor evidence. cve.now starts from recent entries, revisits tracked/news-cited CVEs and checks exact npm packages through its stack endpoint; this is not an exhaustive historical audit of every product. Existing configurations retain explicitly enabled legacy sources; set `osv`, `github` and `kev` to `false` to switch exclusively to cve.now and The Hacker News.

Current evidence and findings are loaded into memory during each scan. Retention is disabled until configured, and protected unresolved records may continue growing even after cleanup is enabled. This release targets small installations. Plan storage and review retention dry runs before increasing scale.

The [security policy](../SECURITY.md) lists the trust model, data handling and coverage limits in full.
