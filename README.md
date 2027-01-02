<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/header-dark.png">
  <img src="assets/header-light.png" alt="Attack Surface Auditor Agent: See what a stranger can read on your own site, before you send a single request. A free, open-source AI agent by Bhawesh Tibrewal." width="100%">
</picture>

# Attack Surface Auditor: see what your website gives away to strangers

AI agent skill for any AI assistant or agent.

<h3>See what a stranger can read on your own site, before you send a single request.</h3>

<a href="LICENSE"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/badge-licence-dark.svg"><img src="assets/badge-licence-light.svg" alt="Licence: APACHE-2.0" height="30"></picture></a> <a href="CHANGELOG.md"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/badge-version-dark.svg"><img src="assets/badge-version-light.svg" alt="Version: 0.4.7" height="30"></picture></a> <a href="https://www.npmjs.com/package/bhaweshtibrewal-crew"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/badge-mcp-dark.svg"><img src="assets/badge-mcp-light.svg" alt="Mcp: ON NPM" height="30"></picture></a> <a href="https://bhaweshtibrewal.com/ai-agents/attack-surface-auditor-agent/"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/badge-site-dark.svg"><img src="assets/badge-site-light.svg" alt="Website of the crew" height="30"></picture></a>

<h3><a href="#quick-install">Install</a> &nbsp;·&nbsp; <a href="https://github.com/bhaweshtibrewal/ai-agents">The whole AI crew</a></h3>

<p><picture><source media="(max-width: 600px)" srcset="assets/demo-phone.svg"><img src="assets/demo.svg" alt="A captured run of exposure_probe.py: it refuses to send until you confirm you own the hosts, then prints a dry-run plan." width="100%"></picture></p>

</div>

**Attack Surface Auditor Agent** (job title: Attack Surface Auditor) is a free, open-source AI agent skill. It runs a consented read-only audit of what anyone on the internet can read from your own sites, repos and shared files, with paced probes, control paths and masked evidence. It works in any AI assistant or agent that loads the open Agent Skills format, local agents included (see [Use it with](#use-it-with)). An `AGENTS.md` copy covers other coding agents.

## What it does

<h3>Nothing is sent by default</h3>

<img align="right" src="assets/row-1.svg" alt="Nothing is sent by default: a captured run" width="470">

The first run only prints the plan: how many hosts, how many requests and how far apart.

<br clear="all">

<h3>It will not run without your word</h3>

<img align="right" src="assets/row-2.svg" alt="It will not run without your word: a captured run" width="470">

Sending needs a flag that says you own every host or have written permission to test it.

<br clear="all">

<h3>A look-alike page is not a leak</h3>

<img align="right" src="assets/row-3.svg" alt="A look-alike page is not a leak: quoted from the worked example" width="470">

Every answer is compared with a made-up control page, so a friendly fallback is not reported as a find.

<br clear="all">

<h3>The gaps are listed too</h3>

<img align="right" src="assets/row-4.svg" alt="The gaps are listed too: quoted from the worked example" width="470">

A host that challenges the bot is stopped and named as not checked, with the manual step to cover it.

<br clear="all">

**What it won't do:** fixing what it finds (use the [Backend Hardening Engineer Agent](https://github.com/bhaweshtibrewal/backend-hardening-engineer-agent)) or rotating a leaked key (use the [Secrets Security Engineer Agent](https://github.com/bhaweshtibrewal/secrets-security-engineer-agent)).

<details>
<summary><b>Everything it does, in full</b></summary>

It finds out what a stranger can read from your own public surface today, with evidence and without changing anything:

1. **Consent guard.** A scope file of owned hosts, a plain-words ownership confirmation and a dry run before any request.
2. **Paced probe.** `exposure_probe.py` sends HEAD requests at least one second apart, never follows redirects and reads at most 2 KB after a 200.
3. **No false clean rows.** Every 200 is compared with a made-up control page by hash and first line. A page that only looks like the fallback is flagged for a manual check, not cleared.
4. **Stops on a challenge.** A bot check, a 503 or a rate limit stops the host and lands in the "not checked" list. So does
   a host that stops answering. Exit code 3 means that some paths could not be checked or need a look by hand. The probe does not see paths that
   are not on its list, pages behind a login or a redirect or other ports.
5. **Other surfaces.** A checklist for public repos and their history, previews, shared files, forms, buckets and domains.
6. **Report.** Verdict first, findings by severity with proof and fix, a clean list, a not-checked list and the method to re-run it.

Secrets are masked to four characters. No body is stored.

</details>

<details>
<summary><b>Repeat the runs on this page</b></summary>

Every terminal on this page is a captured run of the files in this repo. Nothing in it was edited, long lines are only
wrapped. To repeat them:

```bash
git clone https://github.com/bhaweshtibrewal/attack-surface-auditor-agent
cd attack-surface-auditor-agent/examples
python3 ../skills/attack-surface-auditor-agent/scripts/exposure_probe.py --scope scope.txt --send
python3 ../skills/attack-surface-auditor-agent/scripts/exposure_probe.py --scope scope.txt
```

</details>

## Quick install

```bash
npx skills add bhaweshtibrewal/attack-surface-auditor-agent
```

It works in any AI assistant or agent that loads the open Agent Skills format. The routes are under [Use it with](#use-it-with). Every install route is under [Install](#install).

## Use it over MCP

Load this agent, or the whole AI crew, into any AI assistant or agent that speaks MCP with the free local MCP server [bhaweshtibrewal-crew](https://github.com/bhaweshtibrewal/bhaweshtibrewal-crew).
It runs on your own machine and checks every file against the hub catalogue.

```bash
# this agent only
npx -y bhaweshtibrewal-crew --only attack-surface-auditor-agent
# the whole crew
npx -y bhaweshtibrewal-crew
```

Add the line as an MCP server in your assistant's settings. Setup lines for each kind of client are in the [MCP server README](https://github.com/bhaweshtibrewal/bhaweshtibrewal-crew#readme).

<details>
<summary><b>First run, how it works and the rules it follows</b></summary>

## First run

On first use in a project the skill sets itself up. It reads `.crew/profile.md` (shared by every crew member) and
`.crew/attack-surface-auditor-agent.md`, or detects what it can from your project and asks at most 5 short questions with suggested
defaults. It lists candidate hosts from your config, then asks you to confirm the ones you own in the scope file. Setup never stands in for the consent guard. Skip any question, or say "reconfigure" later. No secrets are stored, only environment
variable names.

## How it works

1. The skill is one folder: `skills/attack-surface-auditor-agent/SKILL.md` plus 4 reference files that load only when a step needs them.
2. The agent loads it when a request matches the skill's description, or when it is asked for by name.
3. It follows the written workflow step by step and asks only for what is missing.
4. The skill is plain Markdown plus one standard-library Python script: no binary, no background process and no account.

## Rules it follows

From `SKILL.md`, word for word:

- Work in short, plain sentences.
- Ask only what you need. If the user gave enough, go ahead and say what you assumed.
- Never invent facts, numbers or quotes. Every finding cites the command and the answer that proves it.
- Change nothing. No deletes, no unsharing, no redeploys. The user fixes; you report.

</details>

<details>
<summary><b>When to use it and example prompts</b></summary>

## When to use it

The skill loads when a request looks like one of these:

- "Can anyone read our internal files on the live site?"
- "Audit our public exposure before launch."
- "Are any of our repos, preview links or shared files open to the world?"
- "Re-run last quarter's exposure audit after the fixes."

## Example prompts

```text
Audit what anyone on the internet can read from our sites before launch.
The hosts are in scope.txt and we own all of them.
```

```text
Check whether any of our public repos or preview links leak internal files or keys.
```

```text
Re-run last quarter's exposure audit after the fixes and show what changed.
```

</details>

<details>
<summary><b>Use it with any AI assistant or agent</b></summary>

## Use it with

Attack Surface Auditor Agent is one folder in the open Agent Skills format (`skills/attack-surface-auditor-agent/SKILL.md`), so any AI assistant or agent that loads that format can use it as a skill. This repo's CI checks the format with the Agent Skills validator.

| Where you work | How to add it |
| --- | --- |
| A coding agent that loads skills | Copy `skills/attack-surface-auditor-agent/` into `.agents/skills/` in the project or `~/.agents/skills/` for every project, or into the skills folder your agent's docs name |
| An assistant with a plugin marketplace | `/plugin marketplace add bhaweshtibrewal/ai-agents` then `/plugin install attack-surface-auditor-agent@bhaweshtibrewal` |
| A chat assistant that takes skill uploads | Upload the folder, a `.zip` of it (ready on the [latest release](https://github.com/bhaweshtibrewal/attack-surface-auditor-agent/releases/latest)) or `SKILL.md` as a skill, with code execution on where it asks |
| A chat assistant without skills | Add `SKILL.md` to a project and ask it to follow the file |
| Any assistant that speaks MCP | Add `npx -y bhaweshtibrewal-crew --only attack-surface-auditor-agent` as an MCP server |
| A local agent on a local model | Copy the folder into the agent's skills folder, the same way as a coding agent |
| Any other agent | Point it at `AGENTS.md`, or paste `SKILL.md` into its instructions |

One copy into the shared `.agents/skills/` folder serves every agent that reads it:

```bash
git clone https://github.com/bhaweshtibrewal/attack-surface-auditor-agent
mkdir -p ~/.agents/skills && cp -R attack-surface-auditor-agent/skills/attack-surface-auditor-agent ~/.agents/skills/
```

Helper scripts run only where the agent can run code. Some hosted assistants give them no internet access.

</details>

<details>
<summary><b>FAQ</b></summary>

## FAQ

### What is Attack Surface Auditor Agent?

Attack Surface Auditor Agent is a free, open-source AI agent skill published as part of Bhawesh Tibrewal's AI Crew. It runs a consented read-only audit of what anyone on the internet can read from your own sites, repos and shared files, with paced probes, control paths and masked evidence.

### Does Attack Surface Auditor Agent work with my AI assistant?

Yes. Attack Surface Auditor Agent is a skill in the open Agent Skills format, so any AI assistant or agent that loads `SKILL.md` folders can use it: coding agents, chat assistants that take skill uploads and local agents. One that does not load skills can follow `AGENTS.md`. Every route is under [Use it with](#use-it-with).

### Can Attack Surface Auditor Agent run with a local model?

Yes, through any local agent that loads skills. Copy the folder into `~/.agents/skills/` (or the folder that agent's docs name), then start the agent on a local model.

### How is Attack Surface Auditor Agent installed?

Run `npx skills add bhaweshtibrewal/attack-surface-auditor-agent`. The other routes are under [Install](#install): a plugin marketplace, a manual copy or `AGENTS.md`.

### Is Attack Surface Auditor Agent free?

Yes. It is licensed under Apache-2.0, so it can be used, changed and shared, in commercial work too.

</details>

<details>
<summary><b>Every install route</b></summary>

## Install

### 1. From the crew marketplace (all agents)

```text
/plugin marketplace add bhaweshtibrewal/ai-agents
/plugin install attack-surface-auditor-agent@bhaweshtibrewal
```

### 2. From this repo alone

```text
/plugin marketplace add bhaweshtibrewal/attack-surface-auditor-agent
/plugin install attack-surface-auditor-agent@attack-surface-auditor-agent
```

### 3. `npx skills add`

```bash
npx skills add bhaweshtibrewal/attack-surface-auditor-agent
```

### 4. Manual copy

```bash
git clone https://github.com/bhaweshtibrewal/attack-surface-auditor-agent
cp -R attack-surface-auditor-agent/skills/attack-surface-auditor-agent ~/.agents/skills/
```

For one project only, copy into `<project>/.agents/skills/` instead. An agent that reads skills from another folder names it in its docs.

### 5. Any other AI assistant or agent

Copy `skills/attack-surface-auditor-agent/` into `.agents/skills/` (one project) or `~/.agents/skills/` (all projects). The routes are
under [Use it with](#use-it-with). An agent that does not load skills can follow `AGENTS.md`.

Installer commands change between versions. If one fails, check it against your tool's docs.

</details>

<details>
<summary><b>Repo layout and checks</b></summary>

## Repo layout

```text
skills/attack-surface-auditor-agent/SKILL.md          the workflow (Agent Skills format)
AGENTS.md                         the same workflow for other agents
skills/attack-surface-auditor-agent/scripts/exposure_probe.py   the paced read-only probe
skills/attack-surface-auditor-agent/references/                 probe list, surfaces, report template
tests/                            plain-assert tests (python3 tests/run_all.py)
tools/check_repo.py               lint: leaks, ids, contact details, house style
.claude-plugin/plugin.json        plugin manifest
.claude-plugin/marketplace.json   single-plugin marketplace
.github/workflows/check.yml       CI: lint, skill format check, gitleaks
CHANGELOG.md                      release notes
assets/                           header, demo and social preview images
llms.txt                          a short map of this repo for coding agents
CITATION.cff                      how to cite this repo
.github/repo-meta.json            GitHub description and topics
```

## Checking the repo

```bash
export CHECK_BANNED_WORDS=path/to/banned-words.txt   # your own private list, one word per line, never committed
python3 tools/check_repo.py --generic   # --generic: the video-study checks (post ids, view counts, captions) are off
gitleaks detect --source .
python3 tests/run_all.py   # the tests: standard library only, no network
pip install skills-ref && agentskills validate skills/attack-surface-auditor-agent   # the skills-ref package installs agentskills
```

In CI the word list comes from the `CHECK_BANNED_WORDS` repo secret (the words themselves, one per line) and the
allow list from the `CHECK_ALLOW_PATTERNS` repo secret (one pattern per line).

</details>

## Make this agent better

Did it get something wrong? You can help from your browser. No terminal and no setup.

- **Tell us what went wrong:** [open the form](https://github.com/bhaweshtibrewal/attack-surface-auditor-agent/issues/new?template=agent-got-it-wrong.yml&agent=Attack%20Surface%20Auditor%20Agent). It asks three things: what you asked, what came back and what you expected.
- **Fix the words yourself:** [open this agent's text](https://github.com/bhaweshtibrewal/attack-surface-auditor-agent/edit/main/skills/attack-surface-auditor-agent/SKILL.md), change it and press the green button. GitHub makes
  your own copy and the pull request.
- **Suggest an agent we do not have:** [open the form](https://github.com/bhaweshtibrewal/ai-agents/issues/new?template=request-an-agent.yml).

Every report gets an answer or a fix within 15 days. [How it works, in one page](https://github.com/bhaweshtibrewal/ai-agents/blob/main/CONTRIBUTING.md).

## About the maker

Built by **Bhawesh Tibrewal**, an AI entrepreneur helping the world adapt to AI. His ventures:

- **[Xtarvrse](https://xtarvrse.com)**: starts and runs AI companies, one for each problem people face with AI.
- **[Quayutec](https://quayutec.com)**: one room where AI agents, tools and people work together.
- **[Xtarwall](https://xtarwall.com)**: agentic security for everything you ship.

Want help getting more from this skill, or a version tuned to your team? Connect with Bhawesh on
[LinkedIn](https://www.linkedin.com/in/bhaweshtibrewal), [GitHub](https://github.com/bhaweshtibrewal) or
[bhaweshtibrewal.com](https://bhaweshtibrewal.com).

## Licence

Apache License 2.0. See `LICENSE` and `NOTICE`. To cite this repo, use `CITATION.cff`.

Attack Surface Auditor Agent, Copyright 2026 Bhawesh Tibrewal.

> **See every agent in Bhawesh Tibrewal's AI Crew:** [the crew hub](https://github.com/bhaweshtibrewal/ai-agents) · [the website with every agent](https://bhaweshtibrewal.com/ai-agents/)
