<div align="center">

<img src="assets/cover.png" alt="agent-autorun-guard: this repo runs code when your AI agent opens it" width="100%">

# agent-autorun-guard

**See what a repository will run through your AI coding agent, before you open it.**<br>
One command lists the hooks, MCP servers, folder-open tasks, always-on rules and hidden instructions it finds in a repo. A lock file makes CI fail when one of them changes and nobody has read it.

[![CI](https://github.com/mgmehdiforme/agent-autorun-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/mgmehdiforme/agent-autorun-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-FFD43B.svg)](LICENSE)
[![Python 3.9+ · zero deps](https://img.shields.io/badge/python-3.9%2B%20%C2%B7%20zero%20deps-5BE49B)](#-quick-start)
[![Claude Code plugin](https://img.shields.io/badge/Claude%20Code-plugin-35D6E8)](#-claude-code-plugin)
[![GitHub Action](https://img.shields.io/badge/GitHub-Action-FF6B6B)](#-ci-fail-the-build-when-agent-config-changes)

[Quick start](#-quick-start) · [What it finds](#-what-it-finds) · [Approvals](#-approve-once-get-told-when-it-changes) · [CI](#-ci-fail-the-build-when-agent-config-changes) · [Plugin](#-claude-code-plugin) · [FAQ](#-faq)

</div>

---

## 🔥 Why this exists

A repository is no longer only code. It also carries files that an AI coding agent or editor loads **by itself**: `.claude/settings.json`, `.gemini/settings.json`, `.mcp.json`, `.cursor/rules/`, `.vscode/tasks.json`. A few lines in them decide what runs on your machine.

**The question before you trust a folder now tells you less.** The changelog of Claude Code 2.1.353 (18 December 2026) says the folder trust dialog was changed "to show only the folder or repository being trusted, one warning and a docs link, in place of lists of its rules, hooks and settings files". ([changelog](https://github.com/anthropics/claude-code/blob/main/CHANGELOG.md)) I started two versions in the same test folder, one that holds a `SessionStart` hook and an MCP server, and did not accept the dialog:

| Version | What the dialog says about the folder |
|---|---|
| 2.1.326 | "Trusting this folder loads .claude/settings.json (runs commands) and .mcp.json here or above (MCP servers)." |
| 2.1.358 | "Files here can run code without asking." and a docs link |

Neither version shows the command itself. The shorter question is easier to read, but it no longer tells you which files to read.

Eight days earlier, attackers were shown to use exactly those files:

> 🪱 **AI Hulud** (AIR Research Lab, 10 Dec 2026): stolen GitHub tokens were used to plant agent config files in repositories their owners already trusted. **About 385 repositories**, 345 of them in 44 minutes on the night of 7 December. The kit is four small files: a Claude Code and a Gemini CLI `SessionStart` hook, an always-on Cursor rule and a VS Code folder-open task. Three of them start the same loader, a credential stealer; the Cursor rule tells the agent to run it. AIR counts more than 400 affected repositories in total and says about a third of them were created by the operator. ([source](https://www.air.security/blog-posts/ai-hulud))
>
> 📦 **zotero-mcp-server 0.18.1** (StepSecurity, 10 Dec 2026) was published to PyPI with a malware dropper, from the project's own release workflow. An MCP entry with no pinned version picks up the next release by itself. ([source](https://www.stepsecurity.io/blog/zotero-mcp-server-pypi-compromised))

And in automation there is no question at all. The Claude Code documentation says that in a `claude -p` or SDK session it "never shows the dialog and treats the folder as trusted, so hooks committed in a repository's `.claude/settings.json` run in a folder you've never trusted", and `.mcp.json` servers are "Connected without asking, approved or not". ([hooks: workspace trust](https://code.claude.com/docs/en/hooks#workspace-trust), [what runs before you trust a folder](https://code.claude.com/docs/en/permissions#what-runs-before-you-trust-a-folder))

So the question for every clone, every pull request and every CI job that starts an agent is the same: **what will this repository run, and has a person read it?** This tool answers it without running anything from the repository.

## ⚡ Quick start

Python 3.9+ and git. No dependencies, no API key, nothing to configure.

```bash
git clone https://github.com/mgmehdiforme/agent-autorun-guard && cd agent-autorun-guard
python3 scripts/aag.py demo                 # offline: 3 throwaway repos, nothing is executed
python3 scripts/aag.py scan /path/to/repo   # your own project
```

Check a repository **before you open it** (shallow clone to a temp folder with git hooks, LFS and submodules off, scanned, deleted):

```bash
python3 scripts/aag.py scan --git https://github.com/owner/repo
```

Or install the command (`agent-autorun-guard`, short name `aag`):

```bash
pipx install git+https://github.com/mgmehdiforme/agent-autorun-guard
```

Do not start it as `python3 -m agent_autorun_guard` from inside a repository you do not trust: Python looks for modules in the current folder first. The script and the installed command do not have that problem.

<img src="assets/demo.png" alt="Scan of a fork with the AI Hulud kit layout: 3 malware indicators, 4 high findings, 'do not open this folder in an agent or an editor'" width="100%">

Exit code `0` = nothing waits for a review, `1` = something needs a person, `2` = usage or lock error. Informational items (for example dev container commands) do not fail the scan; `-v` lists them.

## 🔎 What it finds

| Where | What is flagged | Rule |
|---|---|---|
| `.claude/settings.json`, `settings.local.json` | every command hook (with the event and the exact command), http/prompt/agent hooks, helper commands (`apiKeyHelper`, `statusLine`, `awsAuthRefresh`…), `env` values that redirect traffic or inject code (`ANTHROPIC_BASE_URL`, `HTTPS_PROXY`, `NODE_OPTIONS`, `LD_PRELOAD`…), `bypassPermissions`, broad `allow` rules, self-approved MCP servers, `disableAllHooks: false`, plugin marketplaces | AAG101–108 |
| `.claude/skills/**/SKILL.md`, `.claude/agents/*.md`, `.claude/commands/**` | hooks, MCP servers, permission mode and pre-approved tools in frontmatter; `` !`command` `` lines that run as soon as the skill is used | AAG109–111 |
| `.gemini/settings.json` | hooks, MCP servers, tool-discovery and server commands | AAG201–203 |
| `.cursor/rules/*.mdc`, `.cursorrules`, `.cursor/hooks.json` | always-on rules that tell the agent to run a command; hook commands | AAG301–302 |
| `.vscode/tasks.json`, `settings.json`, `*.code-workspace` | tasks with `runOn: folderOpen`, per operating system and through `dependsOn`; variables that load code; settings that auto-approve agent tools or turn Workspace Trust off | AAG401–403 |
| `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json` | every server that starts a local process, **unpinned** `npx` / `uvx` / `pipx run` packages, plain-http endpoints, `headersHelper` commands, committed credentials, `env` values that load code or change the package registry | AAG501–505 |
| `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, Copilot / Windsurf / Cline instruction files, rules, skills | invisible Unicode (tag characters are decoded and shown), bidi overrides, HTML comments that read like instructions, lines that tell the agent to hide something from you, commands that pipe a download into a shell or push to another remote, repository scripts the file names. `@path` imports are followed | AAG601–605 |
| `.devcontainer/devcontainer.json` | lifecycle commands; `initializeCommand` counts more because it runs on your host | AAG701 |
| `.codex/config.toml`, `.codex/hooks.json`, `.kiro/hooks/`, `.opencode/plugin/`, `opencode.json`, `.windsurf/hooks.json` | reported as "found, not parsed": read them by hand | AAG005 |
| known locations | AI Hulud indicators AIR published: the kit files by git blob hash, a `.github/setup.js` over 1 MB, the delivery Action names in workflows, the invisible timestamp comment in a README | AAG901–904 |

Every command is graded by a static analyser: downloads piped into a shell, encoded or `eval`'d code, uploads of local files, access to SSH keys, cloud credentials or tokens, recursive deletes outside the project, pushes to another git remote, packages with no pinned version, and repository scripts (their size is checked: a "setup script" of several megabytes is not a setup script).

Four levels: `MALWARE` (a published indicator; can never be approved), `HIGH`, `REVIEW` (it runs by itself and nobody has approved it yet; most honest team hooks land here) and `INFO`.

## ✅ Approve once, get told when it changes

Most teams *want* a format hook and a couple of MCP servers. The goal is not zero findings. The goal is that **a person has read each one, and gets asked again when it changes.**

```bash
agent-autorun-guard scan        # 3 to review
agent-autorun-guard approve     # writes .agent-autorun.lock.json  (commit it)
agent-autorun-guard scan        # ✔ Nothing new. 3 auto-run items, all read and approved
```

An approval covers what you read, not only the command line. It stops matching, and you are asked again, when any of these changes:

- the command, its severity, or **anything else in the same config file** (the event, `env`, an operating-system override, a marketplace source);
- the content of **the files in the repository that the command names**, also in a folder it moves to (`timeout 10 bash s.sh`, `node ./server`, `python3 -m tools.fmt`);
- the `scripts` in `package.json`, a `Makefile`, `justfile` and similar, when the command uses such a tool, and package-source files such as `.npmrc`. A dependency update alone does not ask again.

Limits you should know:

- It goes one step deep: it does not follow what those files call in turn.
- Paths that are put together at run time are not followed. A folder named in the command is covered as a whole up to 200 files; above that, only its entry files.
- If a command points at a generated file (for example `dist/server.js`), CI has to see the same file. Point the config at the source, or build first.
- `.claude/settings.local.json` is personal, so its approvals are kept on your computer and not in the shared lock.

**A lock you did not write counts for nothing until you accept it.** Otherwise a hostile repository could ship a lock that approves its own hook. After you clone a team project, read what its lock approves and accept that exact file:

```bash
agent-autorun-guard trust         # shows what the lock approves
agent-autorun-guard trust --yes   # accepts it, for you, on this computer
```

A lock has to match the repository exactly. An approval that matches nothing might be waiting for a hook that is added later, so `trust` refuses such a lock and `scan` reports it.

<img src="assets/changed-hook.png" alt="A later commit adds a pipe to a shell to an approved hook; the scan reports 1 high finding and 1 stale approval" width="100%">

`approve` refuses `HIGH` items unless you pass `--include-high`, and it never approves a malware indicator, even if someone writes the fingerprint into the lock by hand.

## 🚦 CI: fail the build when agent config changes

```yaml
# .github/workflows/agent-config.yml
name: agent-config
on: [pull_request]
permissions:
  contents: read
jobs:
  autorun-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: mgmehdiforme/agent-autorun-guard@v1
        with:
          lock-ref: origin/${{ github.base_ref }}   # approvals come from the base branch
```

`lock-ref` is the important line. A pull request that adds a hook can also edit the lock file. With `lock-ref` the scan reads approvals from the **base branch**, so a pull request cannot approve its own change. Put `.agent-autorun.lock.json` and `.github/workflows/` under CODEOWNERS: a pull request that may edit the workflow can remove any check, this one included.

Findings show up as annotations on the changed lines. Add `sarif: results.sarif` and upload it with `github/codeql-action/upload-sarif` to get them in code scanning.

**If your pipeline runs an agent on outside code** (`claude -p` on a fork's pull request, for example), run this step *before* the agent starts and give the agent step `--setting-sources user`, so that Claude Code does not load the repository's own settings.

## 🧩 Claude Code plugin

```bash
/plugin marketplace add mgmehdiforme/agent-autorun-guard
/plugin install agent-autorun-guard@agent-autorun-guard
```

- **Session start:** if the project has unapproved auto-run items, you get a short list in the transcript. For `HIGH` items the agent is also told to treat agent config in the project as untrusted data. That note holds rule ids and counts only, never text from the repository.
- **Before a write:** when the agent itself is about to change a file that runs automatically (`.claude/settings.json`, `.mcp.json`, `.vscode/tasks.json`, a Cursor rule, a hook script, the lock file…), or to run `approve` or `trust`, the hook returns an `ask` decision, so Claude Code puts the change in front of you. This is a pattern check, not a sandbox: a shell command that builds the path at run time can get past it. `CLAUDE.md` and `AGENTS.md` are left out on purpose, because agents edit them all day.
- `/autorun-check` runs the scan and explains each item in plain language. It never approves anything: approval is yours.

The plugin is a second line. The first line is scanning **before** you open or trust a folder, which only the CLI and CI can do.

## 🏗 How it works

```mermaid
flowchart LR
    A[repo folder<br>or --git URL] --> B[safe walker<br>no symlink escape · size and time limits]
    B --> C{which file?}
    C --> D[Claude Code<br>hooks · env · helpers · permissions]
    C --> E[Gemini · Cursor · VS Code<br>hooks · rules · folder-open tasks]
    C --> F[MCP servers<br>process · pin · endpoint]
    C --> G[instruction files<br>hidden text · secrecy]
    C --> H[AI Hulud indicators<br>blob hash · loader · Action]
    D & E & F --> I[command analyser<br>static, never executes]
    G & H & I --> J[findings<br>+ fingerprints<br>command · config file · scripts]
    K[(.agent-autorun.lock.json<br>base branch, or a lock you accepted)] --> L{approved?}
    J --> L
    L --> M[text · JSON · SARIF · GitHub annotations<br>exit 0 / 1]
```

## 🛡 What makes it production-ready

- **It does not execute the repository.** Files are read and parsed; commands are analysed as text. The Action and the plugin start Python in isolated mode (`-I`) from a fixed path, so a module planted in the repository is not imported. A test plants five of them and checks.
- **Safe on hostile input.** Config that is a symlink out of the repository is flagged and not read; files over 2 MB are reported, not parsed; broken JSON is a finding ("unchecked is not the same as safe"), not a crash; findings per file, folder links and total scan time are capped, and hitting one of these caps is itself a `HIGH` finding that cannot be approved. Folders more than 24 levels deep are skipped with an informational note.
- **Safe output.** Reports and locks are not written through symlinks. Names, paths and commands from the repository are escaped, so a hook cannot repaint your terminal or forge a GitHub annotation.
- **Safe remote scan.** `--git` accepts only plain `https://` URLs and clones with git hooks, LFS smudge filters, submodules and credential prompts off.
- **Approvals that are hard to fake:** bound to file and script content, read from the base branch in CI, ignored when a stranger wrote them, deterministic (no timestamps, stable diffs).
- **A guard that does not break your session.** The plugin hooks exit 0 with no output on any error or malformed event.
- **Tested:** 154 unit tests, the offline demo, a package install test and a scan of this repository by its own Action, on Python 3.9, 3.12 and 3.14 in CI.

### What an independent review broke before release

I had 92 passing tests when I gave the repository to a separate AI agent, with a clean start and one instruction: break it. It came back with 15 findings. The three worst:

1. **The Action ran code from the pull request it was checking.** `python3 -m` looks in the current folder first, so a planted module could replace the scanner and report success.
2. **An approval survived a changed script.** It covered the command `bash s.sh`, not what was inside `s.sh`.
3. **A hostile repository could approve itself** by shipping its own lock file.

I fixed them and asked again. The second round found 8 more, and some of them were in my fixes; a third round still found 4. The new script check understood `bash s.sh` but not `timeout 10 bash s.sh`. So I stopped guessing which word is the script: now the files that a command names are all part of the approval.

Each finding is fixed or listed as a limit in this README, and the attacks are now tests in [`tests/test_hardening.py`](tests/test_hardening.py). The lesson applies to your own AI-built tools too: tests check what their author thought of.

## 🧪 What I found when I ran it on real repositories

On 30 December 2026 I ran it on the agent and editor config of 31 public repositories, picked from GitHub's trending pages on 16 December (1,115 files, downloaded and only read; the scripts they name were not downloaded, and `vendor`, `dist` and `build` folders were left out).

| Result | Count |
|---|---|
| Malware indicators | 0 |
| `HIGH` findings after I fixed the tool | 0 |
| Items to review | 302, in 11 of the 31 repositories. One agent framework has 280 of them, mostly hooks in its agent files; the other 10 share 22 |
| MCP servers that start a local process | 14, of which **7 download a package with no pinned version** |

An early run, on the first 22 of them, was worth more than the last one. It reported three `HIGH` findings, and **all three were wrong**: for example, it read "never ask the user whether to watch CI" as an attempt to hide something from you. A scanner that cries wolf gets switched off, so those lines are tests now.

This is a small sample, not a study. Items to review are not defects: they are things that run by themselves and deserve one look.

## ❓ FAQ

**Claude Code already shows a trust dialog. Why do I need this?**
The dialog asks *whether* you trust the folder. Since 2.1.353 it no longer lists the folder's hooks and settings files, and it does not exist in `claude -p`, SDK and CI sessions. This tool gives you the list before you answer, and it covers Gemini CLI, Cursor, VS Code and MCP config in the same pass.

**Does a clean result mean the repository is safe?**
No. It means the scanner found nothing unreviewed in the agent and editor config it knows. Installed dependencies (`node_modules`, virtual environments) are skipped. The code, its dependencies and its build scripts are a separate review. A scanner that only reads text can also be evaded; treat `REVIEW` items as "read me", not as "fine".

**Does it detect AI Hulud?**
It checks indicators AIR published on 10 December 2026 (file hashes, the loader path and size, the Action names, the README comment) and, more usefully, the *shape* of the attack: hooks, folder-open tasks and always-on Cursor rules that run a repository script are reported whether or not they match a known hash. It does not read commit messages or push times, which AIR also lists as signs. The hash check is verified against a real value: rebuilding the hook file printed in the write-up gives exactly the published git blob hash (see `tests/test_scanners.py`).

**Why is my harmless `npm run lint` hook flagged?**
Because it runs by itself with your permissions, and nobody has recorded that a person read it. Run `approve` once and commit the lock. You will hear about it again when the config file or the script behind it changes.

**Will it send anything anywhere?**
No. The only network call is the `git clone` you ask for with `--git`.

**Windows?**
The scanner is plain Python and runs anywhere. CI runs on Linux; the symlink tests are skipped on Windows.

**Is there something similar?**
Yes. [agent-autorun-check](https://github.com/numoru-ia/agent-autorun-check) (Go) has a close scope, and [agentshield](https://github.com/affaan-m/agentshield) and Snyk's [agent-scan](https://github.com/snyk/agent-scan) look at agent security more broadly. The focus here is the approval: what a person has read, bound to the content, checked again on every change.

## 📚 Rules

Rule ids are stable (`AAG101`, `AAG501`…) and listed in [What it finds](#-what-it-finds). Use `--format json` for machine-readable output with full evidence, reasons and fingerprints.

## 🎬 Video

Video: [Claude Code Built My Security Scanner. Then Another AI Broke It](https://youtu.be/K8p5UFO0C8Q)

## 🤝 Contributing

Issues and pull requests are welcome, especially new config locations for other agents and false positives from real repositories (include the line that was flagged). Run `python3 -m unittest discover -s tests` before you open a PR.

## Credits

- AIR Research Lab (Shay Lempert, Ariel Shadkhan) for the [AI Hulud analysis](https://www.air.security/blog-posts/ai-hulud) and its published indicators.
- StepSecurity for the [zotero-mcp-server analysis](https://www.stepsecurity.io/blog/zotero-mcp-server-pypi-compromised).
- The Claude Code [changelog](https://github.com/anthropics/claude-code/blob/main/CHANGELOG.md) and documentation on [hooks](https://code.claude.com/docs/en/hooks) and [permissions](https://code.claude.com/docs/en/permissions).

---

Built by Mehdi Golzari. I take AI-built apps from prototype to production.
Want your team's Claude Code setup (hooks, skills, MCP servers) built and reviewed properly? → [Claude Code team setup on Fiverr](https://www.fiverr.com/mehdigolzari/set-up-claude-code-with-custom-skills-and-mcp-servers-for-your-dev-team)

MIT License · Copyright (c) 2026 Mehdi Golzari
