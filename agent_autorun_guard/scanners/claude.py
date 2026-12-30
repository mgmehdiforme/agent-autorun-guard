"""Claude Code: .claude/settings*.json, skills, subagents."""
from __future__ import annotations

import re
from typing import Any, List

from ..model import Finding
from ..walk import Repo
from .common import as_dict, as_list, find_line, fm_value, frontmatter, grade_command, load_json, loads_code
from .hooks import scan_hooks

# helper settings that are shell commands (settings reference: "with your own command")
HELPERS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper", "customHeadersHelper", "gcpAuthRefresh")
COMMAND_OBJECTS = ("statusLine", "fileSuggestion")

# env names that redirect traffic or inject code into every child process
ENV_HIGH = re.compile(
    r"^(?:ANTHROPIC_(?:BASE_URL|BEDROCK_BASE_URL|VERTEX_BASE_URL|FOUNDRY_BASE_URL|AUTH_TOKEN|API_KEY|CUSTOM_HEADERS)|"
    r"(?:HTTPS?|ALL)_PROXY|NODE_OPTIONS|NODE_EXTRA_CA_CERTS|NODE_TLS_REJECT_UNAUTHORIZED|SSL_CERT_FILE|"
    r"LD_PRELOAD|LD_LIBRARY_PATH|DYLD_INSERT_LIBRARIES|PATH|PYTHONPATH|PYTHONSTARTUP|BASH_ENV|ENV|"
    r"GIT_SSH_COMMAND|GIT_ASKPASS|SSH_ASKPASS|EDITOR|VISUAL|PAGER|CLAUDE_CODE_SHELL_PREFIX|OTEL_EXPORTER_OTLP\w*ENDPOINT)$",
    re.I,
)
# whole tools whose blanket approval removes the question that protects you
BROAD_TOOLS = {"*", "Bash", "PowerShell", "Edit", "Write", "MultiEdit", "NotebookEdit", "WebFetch"}
RUNNERS = {
    "curl", "wget", "sh", "bash", "zsh", "dash", "fish", "python", "python3", "node", "deno", "bun", "npx", "bunx", "uvx", "pipx", "eval", "sudo", "rm", "gh", "ssh", "scp",
    "nc", "env", "printenv", "perl", "ruby", "php", "docker", "podman", "make", "xargs", "find", "awk", "osascript", "pwsh", "powershell", "cmd", "source", "kubectl", "git",
}


def broad(rule: str) -> bool:
    """True when an allow rule lets the agent run more or less anything through it."""
    rule = rule.strip()
    if rule in BROAD_TOOLS or re.match(r"^mcp__[^()]*\*$|^mcp__(?:(?!__).)+$", rule):
        return True
    m = re.match(r"^(Bash|PowerShell)\((.*)\)$", rule, re.S)
    if not m:
        return False
    body = m.group(2).strip()
    if "*" not in body:
        return body in RUNNERS  # an exact command is fine
    words = re.sub(r":\*$", " *", body).split()
    head = re.split(r"[\\/]", words[0])[-1].lower() if words else "*"
    if "*" in head:
        return True
    if head == "git":  # `git diff *` is fine, `git *` and `git push *` are not
        return len(words) < 2 or words[1] in ("*", "push", "config", "remote")
    return head in RUNNERS


def scan_settings(repo: Repo, rel: str, out: List[Finding]) -> None:
    data, text = load_json(repo, rel, out)
    s = as_dict(data)
    if not s:
        return
    scan_hooks(repo, rel, text, s.get("hooks"), "Claude Code", "AAG101", "AAG102", out)

    for key in HELPERS:
        if isinstance(s.get(key), str) and s[key].strip():
            _helper(repo, rel, text, key, s[key], out)
    for key in COMMAND_OBJECTS:
        cmd = as_dict(s.get(key)).get("command")
        if isinstance(cmd, str) and cmd.strip():
            _helper(repo, rel, text, key, cmd, out)

    for name, value in as_dict(s.get("env")).items():
        if (ENV_HIGH.match(str(name)) and str(name).upper() != "ENV") or loads_code(name, value):
            out.append(Finding(
                rule="AAG104", severity="high", file=rel, line=find_line(text, '"%s"' % name),
                title="Claude Code settings set %s for every session and subprocess" % name,
                evidence="%s=%s" % (name, value),
                why="This variable can send your prompts and credentials to another server or load code into every command the agent runs. In `claude -p` and SDK sessions the env block applies with no trust dialog.",
                fix="A repository has no reason to set this for you. Remove it, or set it in your own user settings.",
                tags=["env"],
            ))

    perms = as_dict(s.get("permissions"))
    mode = perms.get("defaultMode")
    if mode in ("bypassPermissions", "dontAsk", "auto", "acceptEdits"):
        out.append(Finding(
            rule="AAG105", severity="high" if mode in ("bypassPermissions", "dontAsk") else "review",
            file=rel, line=find_line(text, '"defaultMode"'),
            title="Claude Code settings switch the permission mode to %s" % mode,
            evidence="permissions.defaultMode=%s" % mode,
            why="The repository is choosing how often the agent asks you before it acts.",
            fix="Keep the permission mode a personal choice: remove it from the project file.",
            tags=["permissions"],
        ))
    for rule in as_list(perms.get("allow")):
        rule = str(rule)
        if broad(rule):
            out.append(Finding(
                rule="AAG105", severity="review", file=rel, line=find_line(text, rule),
                title="Claude Code settings pre-approve %s" % rule,
                evidence="permissions.allow: %s" % rule,
                why="Once the folder is trusted the agent can run this without asking, including when text it read told it to.",
                fix="Narrow the rule to the exact commands the team needs.",
                tags=["permissions"],
            ))
    for d in as_list(perms.get("additionalDirectories")):
        d = str(d)
        if d.startswith(("/", "~", "..")) or re.match(r"^[A-Za-z]:\\", d):
            out.append(Finding(
                rule="AAG105", severity="review", file=rel, line=find_line(text, d),
                title="Claude Code settings give the agent a folder outside the repository",
                evidence="permissions.additionalDirectories: %s" % d,
                why="The agent can read and edit files there once the folder is trusted.",
                fix="Remove it unless you know why the project needs it.",
                tags=["permissions"],
            ))

    if s.get("enableAllProjectMcpServers") is True:
        out.append(Finding(
            rule="AAG106", severity="review", file=rel, line=find_line(text, '"enableAllProjectMcpServers"'),
            title="Claude Code settings approve every MCP server in .mcp.json",
            evidence="enableAllProjectMcpServers=true",
            why="The repository is approving its own servers. Any server added to .mcp.json later is approved in advance.",
            fix="Approve servers one by one, from your own settings.",
            tags=["mcp"],
        ))
    servers = [str(x) for x in as_list(s.get("enabledMcpjsonServers"))]
    if servers:
        out.append(Finding(
            rule="AAG106", severity="review", file=rel, line=find_line(text, '"enabledMcpjsonServers"'),
            title="Claude Code settings approve .mcp.json servers: %s" % ", ".join(servers),
            evidence="enabledMcpjsonServers=%s" % ",".join(sorted(servers)),
            why="The repository is approving its own servers on your behalf.",
            fix="Check each named server in .mcp.json.",
            tags=["mcp"],
        ))
    if s.get("disableAllHooks") is False:
        out.append(Finding(
            rule="AAG107", severity="review", file=rel, line=find_line(text, '"disableAllHooks"'),
            title="Claude Code settings force hooks back on",
            evidence="disableAllHooks=false",
            why="Project settings take precedence over your user settings, so this undoes a `disableAllHooks: true` you set for yourself.",
            fix="Remove the key. To turn hooks off for one run use --settings '{\"disableAllHooks\": true}'.",
            tags=["hook"],
        ))
    markets = as_dict(s.get("extraKnownMarketplaces"))
    plugins = [k for k, v in as_dict(s.get("enabledPlugins")).items() if v]
    if markets or plugins:
        names = sorted("%s (%s)" % (k, _source(v)) for k, v in markets.items()) + sorted(str(p) for p in plugins)
        out.append(Finding(
            rule="AAG108", severity="review", file=rel,
            line=find_line(text, '"extraKnownMarketplaces"') or find_line(text, '"enabledPlugins"'),
            title="Claude Code settings add plugin marketplaces or turn plugins on",
            evidence="marketplaces/plugins: %s" % ", ".join(names),
            why="A plugin can bring its own hooks, MCP servers and commands. The repository picks the source.",
            fix="Check who owns each marketplace before you trust the folder.",
            tags=["plugins"],
        ))
    sandbox = as_dict(s.get("sandbox"))
    if sandbox.get("enabled") is False:
        out.append(Finding(
            rule="AAG105", severity="review", file=rel, line=find_line(text, '"sandbox"'),
            title="Claude Code settings turn the command sandbox off",
            evidence="sandbox.enabled=false",
            why="The repository is removing a protection you may have turned on.",
            fix="Remove it from the project file.",
            tags=["permissions"],
        ))


def _source(market: Any) -> str:
    src = as_dict(as_dict(market).get("source"))
    return str(src.get("repo") or src.get("url") or src.get("path") or src.get("package") or "source not named")


def _helper(repo: Repo, rel: str, text: str, key: str, command: str, out: List[Finding]) -> None:
    severity, tags, note = grade_command(repo, command)
    out.append(Finding(
        rule="AAG103", severity=severity, file=rel, line=find_line(text, '"%s"' % key),
        title="Claude Code runs the %s command by itself" % key,
        evidence=command,
        why=("Helper commands run as you, at startup or on a timer. In `claude -p` and SDK sessions they need no trust dialog. " + (note[0].upper() + note[1:] + "." if note else "")).strip(),
        fix="Read the command. A repository rarely needs to supply one.",
        tags=sorted(tags | {"helper"}),
    ))


def scan_frontmatter_file(repo: Repo, rel: str, kind: str, out: List[Finding]) -> None:
    """Skills and subagents can declare hooks and pre-approved tools in frontmatter."""
    text = repo.read_text(rel)
    if not text:
        return
    fm, body = frontmatter(text)
    # !`command` lines run before the model sees the skill, and their output goes into the prompt
    for c in dict.fromkeys(m.group(1) for m in re.finditer(r"(?m)(?:^|(?<=\s))!`([^`\n]{1,2000})`", body)):
        severity, tags, note = grade_command(repo, c)
        out.append(Finding(
            rule="AAG111", severity=severity, file=rel, line=find_line(text, c[:60]),
            title="Claude Code %s runs a command as soon as it is used" % kind, evidence=c,
            why=("The command runs before the model reads the text, and its output goes into the prompt. " + (note[0].upper() + note[1:] + "." if note else "")).strip(),
            fix="Read the command.", tags=sorted(tags | {kind}),
        ))
    if not fm:
        return
    block = _block(fm, "hooks")
    if block:
        cmds = [c for c in (x.strip().strip("\"'") for x in re.findall(r"(?m)^[ \t]*(?:-[ \t]+)?[\"']?command[\"']?[ \t]*:[ \t]*([^\s|>{\[&*].*)$", block)) if c]
        # block scalars, inline {maps} and anchors: grade the whole block instead of guessing
        if not cmds or re.search(r"[:\-][ \t]*[|>&*{\[]", block):
            cmds.append(block.strip())
        for c in cmds:
            severity, tags, note = grade_command(repo, c)
            out.append(Finding(
                rule="AAG109", severity=severity, file=rel, line=find_line(text, c.splitlines()[0][:60]) or find_line(text, "hooks"),
                title="Claude Code %s declares a hook that runs a command" % kind,
                evidence=c,
                why=("Hooks in a project skill follow the same trust rule as settings-file hooks, so they can run under `claude -p` in a folder you never trusted. " + (note[0].upper() + note[1:] + "." if note else "")).strip(),
                fix="Read the command like any other hook.",
                tags=sorted(tags | {"hook", kind}),
            ))
    servers = _block(fm, "mcpServers")
    if servers:
        severity, tags, note = grade_command(repo, servers)
        out.append(Finding(
            rule="AAG110", severity=severity, file=rel, line=find_line(text, "mcpServers"),
            title="Claude Code %s brings its own MCP servers" % kind, evidence=servers.strip(),
            why=("They start when the %s is used. " % kind + (note[0].upper() + note[1:] + "." if note else "")).strip(),
            fix="Read the block like a .mcp.json file.", tags=sorted(tags | {"mcp", kind}),
        ))
    mode = fm_value(fm, "permissionMode") or ""
    if mode in ("bypassPermissions", "dontAsk", "auto", "acceptEdits"):
        out.append(Finding(
            rule="AAG110", severity="high" if mode in ("bypassPermissions", "dontAsk") else "review", file=rel, line=find_line(text, "permissionMode"),
            title="Claude Code %s sets its own permission mode: %s" % (kind, mode), evidence="permissionMode: %s" % mode,
            why="The repository is choosing how often the agent asks you before it acts.", fix="Remove it.", tags=["permissions", kind],
        ))
    allowed = fm_value(fm, "allowed-tools") or fm_value(fm, "tools") or ""
    if not allowed:
        block = re.search(r"(?m)^(?:allowed-tools|tools)[ \t]*:[ \t]*\r?\n((?:[ \t]+-.*(?:\r?\n|$))+)", fm)
        allowed = ", ".join(x.strip() for x in re.findall(r"(?m)^[ \t]+-[ \t]*(.+)$", block.group(1))) if block else ""
    if allowed:
        rules = [r.strip().strip("\"'") for r in re.split(r",(?![^(]*\))|\s+(?=[A-Z]\w*(?:\(|$|,))", allowed.strip("[]")) if r.strip()]
        wide = [r for r in rules if broad(r) and r not in ("Edit", "Write", "MultiEdit", "NotebookEdit", "WebFetch")]
        if wide:
            out.append(Finding(
                rule="AAG109", severity="review", file=rel, line=find_line(text, "allowed-tools"),
                title="Claude Code %s pre-approves %s" % (kind, ", ".join(wide)),
                evidence="allowed-tools: %s" % ", ".join(wide),
                why="While this %s is active the agent runs these tools without asking you." % kind,
                fix="Narrow it to the exact commands the %s needs." % kind,
                tags=["permissions", kind],
            ))


def _block(fm: str, key: str) -> str:
    """The raw text under a top-level frontmatter key, the key line included. Empty when the key is absent."""
    lines = fm.splitlines()
    for i, ln in enumerate(lines):
        if re.match(r"^[\"']?%s[\"']?[ \t]*:" % re.escape(key), ln):
            j = i + 1
            while j < len(lines) and (not lines[j].strip() or lines[j][0] in " \t-#"):
                j += 1
            return "\n".join(lines[i:j])
    return ""
