"""Walk a repository and hand every agent-facing file to the right scanner."""
from __future__ import annotations

import os
import re
import time
from typing import List, Optional

from . import bind
from .model import RANK, Finding, safe
from .scanners import claude, editors, instructions, ioc, mcp
from .scanners.common import LOADER_BYTES
from .walk import AGENT_DIRS, MAX_READ, Repo

INSTRUCTION_NAMES = {
    "claude.md", "claude.local.md", "agents.md", "agent.md", "gemini.md", ".windsurfrules", ".clinerules",
    ".cursorrules", "copilot-instructions.md", ".goosehints", "conventions.md",
}


def surface_kind(rel: str) -> Optional[str]:
    """Classify a repo-relative posix path. None = not something an agent or editor loads by itself."""
    p = rel.replace("\\", "/")
    low = p.lower()
    parts = low.split("/")
    name = parts[-1]
    parent = parts[-2] if len(parts) > 1 else ""
    if parent == ".claude" and name in ("settings.json", "settings.local.json"):
        return "claude-settings"
    if parent == ".gemini" and name == "settings.json":
        return "gemini-settings"
    if name == ".mcp.json" or (name == "mcp.json" and parent in (".cursor", ".vscode", ".roo", ".kiro", ".gemini", ".codex")) \
            or low.endswith(".kiro/settings/mcp.json") or (parent == ".windsurf" and name == "mcp_config.json"):
        return "mcp"
    if ".cursor/rules/" in "/" + low and name.endswith((".mdc", ".md")):
        return "cursor-rule"
    if name == ".cursorrules":
        return "cursor-rule"
    if parent == ".cursor" and name == "hooks.json":
        return "cursor-hooks"
    if parent == ".vscode" and name == "tasks.json":
        return "vscode-tasks"
    if parent == ".vscode" and name == "settings.json":
        return "vscode-settings"
    if name.endswith(".code-workspace"):
        return "vscode-workspace"
    if name in ("devcontainer.json", ".devcontainer.json") and (name.startswith(".") or ".devcontainer" in parts):
        return "devcontainer"
    if "/.claude/skills/" in "/" + low and name == "skill.md":
        return "claude-skill"
    if "/.claude/agents/" in "/" + low and name.endswith(".md"):
        return "claude-agent"
    if "/.claude/commands/" in "/" + low and name.endswith(".md"):
        return "claude-command"
    if "/.claude/rules/" in "/" + low and name.endswith(".md"):
        return "instructions"
    if ("/.github/instructions/" in "/" + low or "/.github/prompts/" in "/" + low or "/.windsurf/rules/" in "/" + low
            or "/.clinerules/" in "/" + low) and name.endswith(".md"):
        return "instructions"
    if (parent == ".codex" and name in ("config.toml", "hooks.json")) or "/.kiro/hooks/" in "/" + low or "/.opencode/plugin" in "/" + low \
            or name in ("opencode.json", "opencode.jsonc") or (parent == ".windsurf" and name == "hooks.json"):
        return "unparsed"
    if name in INSTRUCTION_NAMES:
        return "instructions"
    if low == ".github/setup.js" or low.endswith("/.github/setup.js"):
        return "loader"
    if "/.github/workflows/" in "/" + low and name.endswith((".yml", ".yaml")):
        return "workflow"
    if name in ("action.yml", "action.yaml") or low.endswith("prep/index.js"):
        return "hash-only"
    if name == "readme.md":
        return "readme"
    return None


MAX_PER_FILE = 300
MAX_LINKS = 50
# findings whose evidence is a command line, or a value that names a file to load
COMMAND_RULES = {"AAG101", "AAG103", "AAG104", "AAG109", "AAG110", "AAG111", "AAG201", "AAG203", "AAG301", "AAG302", "AAG401", "AAG403", "AAG501", "AAG503", "AAG505", "AAG605", "AAG701"}
# surfaces where one finding depends on the whole file (env, matcher, marketplace source, OS override...)
WHOLE_FILE = {
    "claude-settings", "gemini-settings", "mcp", "cursor-hooks", "vscode-tasks", "vscode-settings",
    "vscode-workspace", "devcontainer", "claude-skill", "claude-agent", "claude-command", "unparsed", "cursor-rule",
}


class _TooMany(Exception):
    pass


class _Capped(list):
    """A hostile file must not be able to produce unlimited findings."""

    def append(self, item) -> None:
        if len(self) >= MAX_PER_FILE:
            raise _TooMany()
        super().append(item)


def _in_agent_dir(rel: str) -> bool:
    return any(p in AGENT_DIRS and p != ".github" for p in rel.split("/"))


def scan(root: str, deadline: float = 120.0) -> List[Finding]:
    """Scan a folder. Reads only. Stops after `deadline` seconds and says so in a finding."""
    repo = Repo(root)
    out: List[Finding] = []
    stop_at = time.monotonic() + deadline
    starts = [""]
    links = 0
    timed_out = False
    while starts and not timed_out:
        for rel_dir, dirnames, filenames in repo.walk(starts.pop(0)):
            for d in dirnames:
                rel = (rel_dir + "/" + d) if rel_dir else d
                full = repo.abs(rel)
                if not _in_agent_dir(rel) or not os.path.islink(full):
                    continue
                inside = repo.inside(full)
                out.append(Finding(
                    rule="AAG002", severity="info" if inside else "high", file=rel,
                    title="Agent config folder is a symlink",
                    evidence="%s -> %s" % (rel, os.readlink(full)),
                    why="It points inside the repository, so the target was scanned as well." if inside
                        else "The agent follows the link out of the repository; the target was not scanned.",
                    fix="Replace the link with a real folder.",
                    tags=["symlink"],
                ))
                if inside:
                    # the same target can be linked under two names that mean different things
                    # (.claude/hooks and .claude/skills), so each link is walked under its own name
                    loops = os.path.realpath(os.path.dirname(full) + os.sep).startswith(os.path.realpath(full) + os.sep) or os.path.realpath(full) == repo.root
                    if loops or links >= MAX_LINKS:
                        out.append(_unchecked("AAG004", rel, "A folder link loops or there are too many of them; the target was not checked under this name", "link:" + rel))
                    else:
                        links += 1
                        starts.append(rel)
            for name in filenames:
                if time.monotonic() > stop_at:
                    timed_out = True
                    break
                rel = (rel_dir + "/" + name) if rel_dir else name
                kind = surface_kind(rel)
                if kind:
                    out.extend(_scan_file(repo, rel, kind))
            if timed_out:
                break
    if timed_out:
        out.append(_unchecked("AAG004", ".", "The scan ran out of time, so part of this folder was not checked", "deadline"))
    if repo.too_deep:
        out.append(Finding(rule="AAG004", severity="info", file=".", title="%d folders below the depth limit were not checked" % repo.too_deep, evidence="depth"))
    if repo.exists(".gitmodules"):
        out.append(Finding(rule="AAG004", severity="info", file=".gitmodules", title="This repository has submodules; a submodule that is not checked out was not scanned", evidence="submodules"))
    out.sort(key=lambda f: (-RANK[f.severity], f.file, f.line, f.rule, f.evidence))
    return _dedupe(out)


def _unchecked(rule: str, rel: str, title: str, evidence: str) -> Finding:
    f = Finding(rule=rule, severity="high", file=rel, title=title, evidence=evidence,
                why="Unchecked is not the same as safe.", fix="Read it by hand before an agent opens this folder.")
    f.bindable = False
    return f


def _scan_file(repo: Repo, rel: str, kind: str) -> List[Finding]:
    found = _Capped()
    # `packages/app/.claude/settings.json` belongs to the project folder `packages/app`
    parts = rel.split("/")
    cut = next((i for i, p in enumerate(parts) if p in AGENT_DIRS), len(parts) - 1)
    repo.base = "/".join(parts[:cut])
    if kind not in ("readme", "workflow", "hash-only", "loader"):
        full = repo.abs(rel)
        if os.path.islink(full) and not repo.inside(full):
            return [Finding(
                rule="AAG002", severity="high", file=rel, title="Agent config is a symlink that leaves the repository",
                evidence="%s -> %s" % (rel, os.readlink(full)),
                why="A review of this repository does not show what the agent loads. The target was not read.",
                fix="Replace the symlink with a real file, or remove it.", tags=["symlink"],
            )]
        if repo.size(rel) > MAX_READ:
            return [_bind(repo, kind, Finding(
                rule="AAG003", severity="review", file=rel, title="Agent config is too large to check (%d bytes)" % repo.size(rel),
                evidence="size>%d" % MAX_READ, why="A config file this large cannot be reviewed by a person either.",
                fix="Open it by hand before you open the folder in an agent.",
            ), force=True)]
    extra: List[Finding] = []
    try:
        _dispatch(repo, rel, kind, found)
    except RecursionError:
        extra.append(_unchecked("AAG001", rel, "Agent config is nested too deeply to check", "recursion"))
    except _TooMany:
        extra.append(_unchecked("AAG004", rel, "Agent config has more than %d items; the rest was not checked" % MAX_PER_FILE, "too-many"))
    except Exception as exc:  # noqa: BLE001 - one odd file must not hide the findings in the others
        extra.append(_unchecked("AAG001", rel, "Agent config could not be checked (%s)" % type(exc).__name__, "error"))
    return [_bind(repo, kind, f) for f in list(found) + extra]


def _bind(repo: Repo, kind: str, f: Finding, force: bool = False) -> Finding:
    try:
        return _bind_all(repo, kind, f, force)
    except Exception:  # noqa: BLE001 - not bound = cannot be approved
        f.bindable = False
        return f


def _bind_all(repo: Repo, kind: str, f: Finding, force: bool = False) -> Finding:
    """Tie the approval to everything that decides what runs: the config file, and every file in
    the repository that the command names (see bind.py)."""
    parts = {}
    if kind in WHOLE_FILE or force:
        parts["config"] = repo.sha256(f.file)
    if f.rule in COMMAND_RULES:
        found = bind.parts(repo, f.evidence, f.cwds)
        if found is None:
            f.bindable = False
        else:
            parts.update(found)
            big = [p for p in found if re.search(r"\.(?:[cm]?[jt]sx?|py|sh|bash|rb|pl|php|ps1)$", p) and repo.size(p) > LOADER_BYTES]
            if big and RANK[f.severity] < RANK["high"]:
                f.severity = "high"
                f.why = (f.why + " %s is over 1 MB: far too large for a setup script." % safe(big[0], 120)).strip()
    if any(h is None for h in parts.values()):
        f.bindable = False
    f.bind = "\x1e".join("%s=%s" % (n, h) for n, h in sorted(parts.items()))
    return f


def _dedupe(findings: List[Finding]) -> List[Finding]:
    seen = set()
    out = []
    for f in findings:
        if f.fingerprint in seen:
            continue
        seen.add(f.fingerprint)
        out.append(f)
    return out


def _dispatch(repo: Repo, rel: str, kind: str, out: List[Finding]) -> None:
    if kind == "claude-settings":
        ioc.check_hash(repo, rel, out)
        claude.scan_settings(repo, rel, out)
    elif kind == "gemini-settings":
        ioc.check_hash(repo, rel, out)
        editors.scan_gemini_settings(repo, rel, out)
    elif kind == "mcp":
        mcp.scan_file(repo, rel, out)
    elif kind == "cursor-rule":
        ioc.check_hash(repo, rel, out)
        editors.scan_cursor_rule(repo, rel, out)
        instructions.scan_instruction_file(repo, rel, out)
    elif kind == "cursor-hooks":
        editors.scan_cursor_hooks(repo, rel, out)
    elif kind == "vscode-tasks":
        ioc.check_hash(repo, rel, out)
        editors.scan_vscode_tasks(repo, rel, out)
    elif kind == "vscode-settings":
        editors.scan_vscode_settings(repo, rel, out)
    elif kind == "vscode-workspace":
        _workspace(repo, rel, out)
    elif kind == "devcontainer":
        editors.scan_devcontainer(repo, rel, out)
    elif kind in ("claude-skill", "claude-agent", "claude-command"):
        claude.scan_frontmatter_file(repo, rel, kind.split("-")[1], out)
        instructions.scan_instruction_file(repo, rel, out)
    elif kind == "unparsed":
        out.append(Finding(
            rule="AAG005", severity="review", file=rel, title="Agent config this tool finds but does not parse",
            evidence=rel, why="Files of this kind can start commands or MCP servers. Only a person has checked it once it is approved.",
            fix="Read it by hand, then approve it. Any later change asks again.", tags=["unparsed"],
        ))
    elif kind == "instructions":
        instructions.scan_instruction_file(repo, rel, out)
    elif kind == "loader":
        ioc.check_hash(repo, rel, out)
        ioc.check_loader(repo, rel, out)
    elif kind == "workflow":
        ioc.check_workflow(repo, rel, out)
    elif kind == "hash-only":
        ioc.check_hash(repo, rel, out)
    elif kind == "readme":
        ioc.check_text_markers(repo, rel, out)


def _workspace(repo: Repo, rel: str, out: List[Finding]) -> None:
    """A .code-workspace file can carry tasks, settings and MCP servers."""
    from .scanners.common import as_dict, load_json

    data, text = load_json(repo, rel, out)
    d = as_dict(data)
    editors.tasks(repo, rel, text, as_dict(d.get("tasks")), out)
    editors.settings(repo, rel, text, as_dict(d.get("settings")), out)
    for block in (as_dict(d.get("mcp")), as_dict(as_dict(d.get("settings")).get("mcp"))):
        mcp.scan_servers(repo, rel, text, block.get("servers"), out)
