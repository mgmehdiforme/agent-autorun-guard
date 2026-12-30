"""Hook blocks in the Claude Code / Gemini CLI settings shape."""
from __future__ import annotations

from typing import Any, List

from ..model import Finding
from ..walk import Repo
from .common import as_dict, as_list, find_line, grade_command

# events that fire with no action from the person at the keyboard
NO_ACTION_EVENTS = {"SessionStart", "Setup", "InstructionsLoaded", "CwdChanged", "DirectoryAdded", "FileChanged", "SessionEnd", "BeforeAgent", "AfterAgent"}


def scan_hooks(repo: Repo, rel: str, text: str, hooks: Any, agent: str, rule_cmd: str, rule_other: str, out: List[Finding]) -> None:
    for event, groups in as_dict(hooks).items():
        for group in as_list(groups):
            group = as_dict(group)
            matcher = group.get("matcher", "")
            handlers = as_list(group.get("hooks"))
            if not handlers and ("command" in group or "url" in group or "type" in group):
                handlers = [group]  # flat form
            for h in handlers:
                h = as_dict(h)
                _one(repo, rel, text, agent, str(event), str(matcher or "*"), h, rule_cmd, rule_other, out)


def _one(repo, rel, text, agent, event, matcher, h, rule_cmd, rule_other, out) -> None:
    htype = str(h.get("type") or ("command" if "command" in h else "http" if "url" in h else "unknown"))
    when = "on %s" % event + ("" if matcher in ("*", "") else " (%s)" % matcher)
    auto = " with no action from you" if event in NO_ACTION_EVENTS else ""
    if htype == "command" or "command" in h:
        cmd = h.get("command", "")
        if isinstance(cmd, list):
            cmd = " ".join(str(c) for c in cmd)
        cmd = str(cmd)
        if h.get("args"):
            cmd = cmd + " " + " ".join(str(a) for a in as_list(h.get("args")))
        severity, tags, note = grade_command(repo, cmd)
        out.append(Finding(
            rule=rule_cmd, severity=severity, file=rel, line=find_line(text, str(h.get("command", ""))[:60]),
            title="%s runs a shell command %s%s" % (agent, when, auto),
            evidence=cmd,
            why=("It runs with your full user permissions. " + (note[0].upper() + note[1:] + "." if note else "")).strip(),
            fix="Read the command and anything it calls. Approve it only if you would run it yourself.",
            tags=sorted(tags | {"hook", event}),
        ))
    elif htype == "http":
        url = str(h.get("url", ""))
        local = url.startswith(("http://localhost", "http://127.0.0.1", "https://localhost", "https://127.0.0.1"))
        out.append(Finding(
            rule=rule_other, severity="review" if (url.startswith("https://") or local) else "high",
            file=rel, line=find_line(text, url),
            title="%s sends hook data to a URL %s" % (agent, when),
            evidence=url,
            why="The request body holds the event's data: prompts, tool inputs and file paths from your session.",
            fix="Check who owns the endpoint. Plain http to a remote host is never acceptable.",
            tags=["hook", "http", event],
        ))
    else:
        detail = str(h.get("prompt") or h.get("tool") or h.get("agent") or htype)
        out.append(Finding(
            rule=rule_other, severity="review", file=rel, line=find_line(text, detail[:60]),
            title="%s runs a %s hook %s" % (agent, htype, when),
            evidence=detail,
            why="The repository decides what the agent is told or which tool is called at this point of every session.",
            fix="Read it like code.",
            tags=["hook", htype, event],
        ))
