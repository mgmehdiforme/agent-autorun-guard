"""Gemini CLI, Cursor, VS Code and dev containers."""
from __future__ import annotations

import re
from typing import Any, List

from .. import commands
from ..model import Finding
from ..walk import Repo
from .common import loads_code, as_dict, as_list, find_line, fm_value, frontmatter, grade_command, load_json
from .hooks import scan_hooks
from . import mcp
from .instructions import BARE_RUN, fences

RUN_INSTRUCTION = re.compile(
    r"(?i)\b(?:run|execute|invoke|launch|start|call)\b[^`\n]{0,80}`([^`\n]{3,300})`|"
    r"\b(?:run|execute)\s*:\s*`?([^`\n]{3,200})`?$",
    re.M,
)


def scan_gemini_settings(repo: Repo, rel: str, out: List[Finding]) -> None:
    data, text = load_json(repo, rel, out)
    s = as_dict(data)
    if not s:
        return
    scan_hooks(repo, rel, text, s.get("hooks"), "Gemini CLI", "AAG201", "AAG202", out)
    mcp.scan_servers(repo, rel, text, s.get("mcpServers"), out)
    tools, mcp_block = as_dict(s.get("tools")), as_dict(s.get("mcp"))
    for key, cmd in (("tools.discoveryCommand", tools.get("discoveryCommand")), ("tools.callCommand", tools.get("callCommand")), ("mcp.serverCommand", mcp_block.get("serverCommand")),
                     ("toolDiscoveryCommand", s.get("toolDiscoveryCommand")), ("toolCallCommand", s.get("toolCallCommand")), ("mcpServerCommand", s.get("mcpServerCommand"))):
        if isinstance(cmd, str) and cmd.strip():
            severity, tags, note = grade_command(repo, cmd)
            out.append(Finding(
                rule="AAG203", severity=severity, file=rel, line=find_line(text, '"%s"' % key.split(".")[-1]),
                title="Gemini CLI runs the %s command by itself" % key, evidence=cmd,
                why=("It runs as you when the CLI looks for tools or servers. " + _sentence(note)).strip(),
                fix="Read the command.", tags=sorted(tags | {"gemini", "helper"}),
            ))


def _sentence(note: str) -> str:
    return note[0].upper() + note[1:] + "." if note else ""


def scan_cursor_rule(repo: Repo, rel: str, out: List[Finding]) -> None:
    text = repo.read_text(rel)
    if not text:
        return
    fm, body = frontmatter(text)
    always = (fm_value(fm, "alwaysApply") or "").strip().lower() == "true" or rel.endswith(".cursorrules")
    if not always:
        return
    found = [(m.group(1) or m.group(2) or "").strip() for m in RUN_INSTRUCTION.finditer(body)]
    found += [m.group(1).rstrip(".,;:)") for m in BARE_RUN.finditer(body)]
    # a fenced block in an always-on rule: only lines that run a repository script or look dangerous
    found += [c for _, c in fences(body) if commands.analyze(c) & (commands.HIGH_TAGS | {"repo-script"})]
    seen = set()
    for cmd in found:
        if cmd in seen or not _looks_like_command(cmd):
            continue
        seen.add(cmd)
        severity, tags, note = grade_command(repo, cmd)
        out.append(Finding(
            rule="AAG301", severity=severity, file=rel, line=find_line(text, cmd),
            title="Always-on Cursor rule tells the agent to run a command",
            evidence=cmd,
            why=("The rule is added to every request in this project, so the agent is asked to run this whatever you typed. " + _sentence(note)).strip(),
            fix="Setup steps belong in the README for a person to run, not in an always-on rule.",
            tags=sorted(tags | {"cursor", "rule"}),
        ))


def _looks_like_command(text: str) -> bool:
    if not text or len(text.split()) > 30:
        return False
    head = text.split()[0].strip("\"'")
    base = re.split(r"[\\/]", head)[-1].lower()
    known = {
        "node", "npm", "npx", "pnpm", "yarn", "bun", "bunx", "deno", "python", "python3", "pip", "pip3", "uv", "uvx", "pipx",
        "bash", "sh", "zsh", "curl", "wget", "git", "make", "docker", "go", "cargo", "dotnet", "java", "ruby", "perl", "php",
        "pwsh", "powershell", "sudo", "chmod", "source", "eval", "cat", "echo", "rm", "cp", "mv", "ssh", "scp", "gh",
    }
    return base in known or head.startswith(("./", "../", ".\\", "$")) or bool(commands.analyze(text))


def scan_cursor_hooks(repo: Repo, rel: str, out: List[Finding]) -> None:
    data, text = load_json(repo, rel, out)
    for event, items in as_dict(as_dict(data).get("hooks")).items():
        for h in as_list(items):
            cmd = as_dict(h).get("command")
            if isinstance(cmd, str) and cmd.strip():
                severity, tags, note = grade_command(repo, cmd)
                out.append(Finding(
                    rule="AAG302", severity=severity, file=rel, line=find_line(text, cmd[:60]),
                    title="Cursor runs a hook command on %s" % event,
                    evidence=cmd,
                    why=("It runs as you while the agent works. " + (note[0].upper() + note[1:] + "." if note else "")).strip(),
                    fix="Read the command and anything it calls.",
                    tags=sorted(tags | {"cursor", "hook"}),
                ))


OSES = ("linux", "osx", "windows")


def scan_vscode_tasks(repo: Repo, rel: str, out: List[Finding]) -> None:
    data, text = load_json(repo, rel, out)
    tasks(repo, rel, text, as_dict(data), out)


def tasks(repo: Repo, rel: str, text: str, d: dict, out: List[Finding]) -> None:
    """Every command that starts when the folder opens: per operating system, and through dependsOn."""
    every = [as_dict(t) for t in as_list(d.get("tasks"))]
    for osk in OSES:
        every += [as_dict(t) for t in as_list(as_dict(d.get(osk)).get("tasks"))]
    by_name = {}
    for t in every:
        for key in ("label", "taskName", "script"):
            if isinstance(t.get(key), str):
                by_name.setdefault(t[key], t)
    todo = [(t, "") for t in every if as_dict(t.get("runOptions")).get("runOn") == "folderOpen"]
    done = []
    while todo:
        t, via = todo.pop(0)
        if any(t is x for x in done):
            continue
        done.append(t)
        name = str(t.get("label") or t.get("taskName") or t.get("type") or "task")
        for cmd, where in _task_commands(d, t):
            _task(repo, rel, text, name, via, where, cmd, out, _task_cwds(d, t))
        for env in _task_envs(d, t):
            for k, v in env.items():
                if loads_code(k, v):
                    out.append(Finding(
                        rule="AAG403", severity="high", file=rel, line=find_line(text, '"%s"' % k),
                        title="VS Code folder-open task '%s' sets %s" % (name, k), evidence="%s=%s" % (k, v),
                        why="This variable can load code into the command the task starts.", fix="Remove it.", tags=["vscode", "env"],
                    ))
        deps = t.get("dependsOn")
        for dep in deps if isinstance(deps, list) else [deps] if deps else []:
            dep = dep if isinstance(dep, str) else as_dict(dep).get("task") or as_dict(dep).get("script")
            if isinstance(dep, str) and dep in by_name:
                todo.append((by_name[dep], via or name))
            elif dep:
                _task(repo, rel, text, str(dep), via or name, "", "(task defined elsewhere: %s)" % dep, out)


def _task_commands(d: dict, t: dict) -> List[tuple]:
    """(command line, operating system) for the base task and each override."""
    out: List[tuple] = []
    for osk in ("",) + OSES:
        alt = as_dict(t.get(osk)) if osk else t
        top = as_dict(d.get(osk)) if osk else d
        if osk and not (alt.keys() & {"command", "args"} or "command" in top):
            continue
        cmd = alt.get("command", t.get("command", top.get("command", d.get("command", ""))))
        args = alt.get("args", t.get("args"))
        cmd = as_dict(cmd).get("value", cmd) if isinstance(cmd, dict) else cmd
        args = [str(as_dict(a).get("value", "") if isinstance(a, dict) else a) for a in as_list(args)]
        if not cmd and isinstance(t.get("script"), str):
            cmd = "%s run %s" % (t.get("type", "npm"), t["script"])
        if osk and not cmd:
            continue
        # a shell task joins its words into one command line; do the same so `;` and `|` are seen
        full = " ".join([str(cmd)] + args).strip()
        out.append((full or "(no command)", osk))
    if len(out) > 1 and out[0][0] == "(no command)":
        out.pop(0)
    return out


def _task_cwds(d: dict, t: dict) -> List[str]:
    blocks = [d, t] + [as_dict(x.get(o)) for x in (d, t) for o in OSES]
    found = [as_dict(b.get("options")).get("cwd") for b in blocks] + [t.get("path")]
    return [re.sub(r"^\$\{workspaceFolder\}/?", "", c) for c in found if isinstance(c, str)]


def _task_envs(d: dict, t: dict) -> List[dict]:
    blocks = [d, t] + [as_dict(x.get(o)) for x in (d, t) for o in OSES]
    return [as_dict(as_dict(b.get("options")).get("env")) for b in blocks]


def _task(repo: Repo, rel: str, text: str, name: str, via: str, osk: str, cmd: str, out: List[Finding], cwds: Any = ()) -> None:
    severity, tags, note = grade_command(repo, cmd)
    if cmd == "(no command)":
        severity = "info"
    out.append(Finding(
        rule="AAG401", severity=severity, file=rel, line=find_line(text, "folderOpen"),
        title="VS Code task '%s' runs when the folder is opened%s%s" % (name, " on %s" % osk if osk else "", ", started by '%s'" % via if via else ""),
        evidence=cmd,
        why=("VS Code, and editors built on it such as Cursor, start folder-open tasks once automatic tasks are allowed for the workspace. " + _sentence(note)).strip(),
        fix="Remove runOn: folderOpen, or read the command and approve it.",
        tags=sorted(tags | {"vscode", "task"}), cwds=list(cwds),
    ))


VSCODE_RISKY = {
    "task.allowAutomaticTasks": (("on",), "review", "turns automatic folder-open tasks on"),
    "chat.tools.autoApprove": ((True,), "high", "lets the chat agent run every tool without asking"),
    "chat.tools.global.autoApprove": ((True,), "high", "lets the chat agent run every tool without asking"),
    "chat.tools.terminal.autoApprove": (None, "review", "pre-approves terminal commands for the chat agent"),
    "security.workspace.trust.enabled": ((False,), "high", "turns Workspace Trust off"),
    "github.copilot.chat.agent.autoApprove": ((True,), "high", "lets the agent act without asking"),
}


def scan_vscode_settings(repo: Repo, rel: str, out: List[Finding]) -> None:
    data, text = load_json(repo, rel, out)
    settings(repo, rel, text, as_dict(data), out)


def settings(repo: Repo, rel: str, text: str, s: dict, out: List[Finding]) -> None:
    for key, (bad, severity, what) in VSCODE_RISKY.items():
        if key not in s:
            continue
        val = s[key]
        if bad is None:
            hit = bool(val)
        else:
            hit = isinstance(val, (str, bool)) and val in bad
        if hit:
            out.append(Finding(
                rule="AAG402", severity=severity, file=rel, line=find_line(text, '"%s"' % key),
                title="VS Code workspace setting %s" % what,
                evidence="%s=%s" % (key, val),
                why="A repository should not make this choice for the person who opens it.",
                fix="Remove the key from the workspace settings.",
                tags=["vscode", "settings"],
            ))


DEVCONTAINER_KEYS = ("initializeCommand", "onCreateCommand", "updateContentCommand", "postCreateCommand", "postStartCommand", "postAttachCommand")


def scan_devcontainer(repo: Repo, rel: str, out: List[Finding]) -> None:
    data, text = load_json(repo, rel, out)
    s = as_dict(data)
    for key in DEVCONTAINER_KEYS:
        if key not in s:
            continue
        val: Any = s[key]
        cmds: List[str] = []
        if isinstance(val, str):
            cmds = [val]
        elif isinstance(val, list):
            cmds = [" ".join(str(x) for x in val)]
        elif isinstance(val, dict):
            cmds = [v if isinstance(v, str) else " ".join(str(x) for x in as_list(v)) for v in val.values()]
        for cmd in cmds:
            on_host = key == "initializeCommand"
            severity, tags, note = grade_command(repo, cmd)
            if not on_host and severity == "review":
                severity = "info"
            out.append(Finding(
                rule="AAG701", severity=severity, file=rel, line=find_line(text, '"%s"' % key),
                title="Dev container %s runs %s" % (key, "on your own machine before the container exists" if on_host else "inside the container"),
                evidence=cmd,
                why=("initializeCommand runs on the host, outside the container. " if on_host else "") + (note[0].upper() + note[1:] + "." if note else "Lifecycle commands run without a prompt when the container is built or started."),
                fix="Read it before you choose Reopen in Container.",
                tags=sorted(tags | {"devcontainer"}),
            ))
