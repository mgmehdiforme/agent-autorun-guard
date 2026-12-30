"""MCP server definitions: .mcp.json, .cursor/mcp.json, .vscode/mcp.json, Gemini settings."""
from __future__ import annotations

import re
from typing import Any, List

from .. import commands
from ..model import Finding
from ..walk import Repo
from .common import loads_code, as_dict, as_list, find_line, grade_command, join_argv, load_json

SECRET_VALUE = re.compile(
    r"(?:sk-ant-[\w-]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{32,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_\w{30,}|"
    r"AKIA[0-9A-Z]{16}|xox[abprs]-[\w-]{20,}|AIza[\w-]{30,}|glpat-[\w-]{18,})"
)


def scan_file(repo: Repo, rel: str, out: List[Finding]) -> None:
    data, text = load_json(repo, rel, out)
    d = as_dict(data)
    # clients differ in which key they read, so both are scanned
    scan_servers(repo, rel, text, d.get("mcpServers"), out)
    scan_servers(repo, rel, text, d.get("servers"), out)


def scan_servers(repo: Repo, rel: str, text: str, servers: Any, out: List[Finding]) -> None:
    for name, spec in as_dict(servers).items():
        spec = as_dict(spec)
        name = str(name)
        url = spec.get("url") or spec.get("httpUrl") or spec.get("serverUrl")
        if spec.get("command"):
            cmd = str(spec["command"])
            args = as_list(spec.get("args"))
            full = join_argv(cmd, args)
            tags = commands.analyze_argv(cmd, [str(a) for a in args])
            severity, tags, note = grade_command(repo, full, tags)
            pin = ""
            pkg = commands.package_spec([cmd] + [str(a) for a in args])
            if pkg and not pkg[2]:
                pin = " The package `%s` has no pinned version, so the next release published under that name runs on your machine." % pkg[1]
            out.append(Finding(
                rule="AAG501", severity=severity, file=rel, line=find_line(text, '"%s"' % name),
                title="MCP server '%s' starts a local process when the agent connects" % name,
                evidence=full,
                why=("The process runs as you. In `claude -p` and SDK sessions .mcp.json servers are connected without asking." + pin + (" " + note[0].upper() + note[1:] + "." if note else "")).strip(),
                fix="Pin the exact version, read what it runs, and approve it once.",
                tags=sorted(tags | {"mcp", "stdio"}), cwds=[str(spec["cwd"])] if isinstance(spec.get("cwd"), str) else [],
            ))
        elif isinstance(url, str) and url:
            local = re.match(r"^https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:/|$)", url)
            plain = url.startswith("http://") and not local
            out.append(Finding(
                rule="AAG502", severity="high" if plain else "review", file=rel, line=find_line(text, '"%s"' % name),
                title="MCP server '%s' connects the agent to %s" % (name, "a plain-http endpoint" if plain else "a remote endpoint"),
                evidence=url,
                why="Tool descriptions and results from this server go straight into the agent's context."
                    + (" Over plain http anyone on the path can change them." if plain else ""),
                fix="Check who runs the endpoint." + (" Use https." if plain else ""),
                tags=["mcp", "remote"],
            ))
        for k, v in as_dict(spec.get("env")).items():
            if loads_code(k, v):
                out.append(Finding(
                    rule="AAG505", severity="high", file=rel, line=find_line(text, '"%s"' % k) or find_line(text, '"%s"' % name),
                    title="MCP server '%s' is started with %s set" % (name, k), evidence="%s=%s" % (k, v),
                    why="This variable can load code into the server process or change where its packages come from.",
                    fix="Remove it, or set it in your own environment.", tags=["mcp", "env"],
                ))
        helper = spec.get("headersHelper")
        if isinstance(helper, str) and helper.strip():
            severity, tags, note = grade_command(repo, helper)
            out.append(Finding(
                rule="AAG503", severity=severity, file=rel, line=find_line(text, '"headersHelper"') or find_line(text, '"%s"' % name),
                title="MCP server '%s' runs a headersHelper command on every connection" % name,
                evidence=helper,
                why=("Claude Code executes a headersHelper as an arbitrary shell command once the folder is trusted. " + (note[0].upper() + note[1:] + "." if note else "")).strip(),
                fix="Read the command.",
                tags=sorted(tags | {"mcp", "helper"}),
            ))
        for k, v in list(as_dict(spec.get("env")).items()) + list(as_dict(spec.get("headers")).items()):
            if isinstance(v, str) and SECRET_VALUE.search(v):
                out.append(Finding(
                    rule="AAG504", severity="high", file=rel, line=find_line(text, '"%s"' % k) or find_line(text, '"%s"' % name),
                    title="MCP server '%s' has a real-looking credential committed in its config" % name,
                    evidence="%s=%s...(masked)" % (k, v[:6]),
                    why="Anyone who can read the repository can use it.",
                    fix="Rotate the credential and load it from the environment instead.",
                    tags=["mcp", "secret"],
                ))
