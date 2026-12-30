"""Helpers shared by the scanners."""
from __future__ import annotations

import re
import shlex
from typing import Any, List, Optional, Set, Tuple

from .. import commands
from ..jsonc import loads
from ..model import Finding
from ..walk import MAX_READ, Repo, line_of  # noqa: F401

LOADER_BYTES = 1024 * 1024  # a "setup script" above 1 MB is not a setup script


def load_json(repo: Repo, rel: str, out: List[Finding]) -> Tuple[Optional[Any], str]:
    """Read and parse a JSON(C) config file. Adds a finding when it cannot be checked."""
    if repo.is_symlink(rel):
        out.append(Finding(
            rule="AAG002", severity="high", file=rel,
            title="Agent config is a symlink",
            evidence=rel,
            why="A symlinked config can point outside the repository, so a review of the repository does not cover what the agent loads.",
            fix="Replace the symlink with a real file, or remove it.",
            tags=["symlink"],
        ))
        if not repo.inside(repo.abs(rel)):
            return None, ""
    size = repo.size(rel)
    if size > MAX_READ:
        out.append(Finding(
            rule="AAG003", severity="review", file=rel,
            title="Agent config is too large to check (%d bytes)" % size,
            evidence="size>%d" % MAX_READ,
            why="A config file this large cannot be reviewed by a person either.",
            fix="Open it by hand before you open the folder in an agent.",
        ))
        return None, ""
    text = repo.read_text(rel)
    if text is None:
        return None, ""
    if not text.strip():
        return None, text
    try:
        return loads(text), text
    except ValueError as exc:
        out.append(Finding(
            rule="AAG001", severity="review", file=rel,
            title="Agent config is not valid JSON, so it could not be checked",
            evidence=str(exc)[:120],
            why="The agent's own parser may be more forgiving than this one. Unchecked is not the same as safe.",
            fix="Fix the syntax or read the file by hand.",
        ))
        return None, text


def grade_command(repo: Repo, command: str, tags: Optional[Set[str]] = None, base: str = "review") -> Tuple[str, Set[str], str]:
    """Return (severity, tags, note) for a command that would run automatically."""
    tags = set(tags) if tags is not None else commands.analyze(command)
    notes: List[str] = []
    severity = base
    if tags & commands.HIGH_TAGS:
        severity = "high"
    if "network" in tags and "inline-code" in tags:
        severity = "high"
    for script in commands.repo_scripts(command)[:20]:
        rel = re.sub(r"^\./", "", script)
        found = repo.resolve(script)
        if found is None and ".." in rel.split("/"):
            notes.append("runs a script outside the repository (%s)" % script)
            severity = "high"
        elif found:
            rel = found
            size = repo.size(rel)
            if size > LOADER_BYTES:
                notes.append("%s is %.1f MB: far too large for a setup script" % (rel, size / 1048576.0))
                severity = "high"
            else:
                notes.append("runs %s from this repository (%d bytes): read it too" % (rel, size))
        else:
            notes.append("%s is not in the repository yet; whatever appears there will run" % rel)
    desc = commands.describe(tags - {"repo-script"})
    if desc:
        notes.insert(0, desc)
    return severity, tags, "; ".join(notes)


def join_argv(command: str, args: Any) -> str:
    argv = [str(command)] + [str(a) for a in (args if isinstance(args, list) else [])]
    return " ".join(shlex.quote(a) if re.search(r"[\s\"'$`|;&<>()]", a) else a for a in argv)


def find_line(text: str, needle: str) -> int:
    return line_of(text, needle)


def as_dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def as_list(value: Any) -> list:
    return value if isinstance(value, list) else []


def frontmatter(text: str) -> Tuple[str, str]:
    """Split a Markdown file into (frontmatter, body). No YAML library needed."""
    if text.startswith("﻿"):
        text = text[1:]
    m = re.match(r"^---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|$)", text, re.S)
    if not m:
        return "", text
    return m.group(1), text[m.end():]


def fm_value(fm: str, key: str) -> Optional[str]:
    m = re.search(r"(?mi)^[\"']?%s[\"']?[ \t]*:[ \t]*(.*)$" % re.escape(key), fm)
    return re.sub(r"(?:^|[ \t]+)#.*$", "", m.group(1)).strip().strip("\"'") if m else None


# env names that load code into, or change the package source of, any process they reach
CODE_ENV = re.compile(
    r"^(?:NODE_OPTIONS|NODE_EXTRA_CA_CERTS|NODE_TLS_REJECT_UNAUTHORIZED|SSL_CERT_FILE|LD_PRELOAD|LD_LIBRARY_PATH|DYLD_INSERT_LIBRARIES|"
    r"PATH|PYTHONPATH|PYTHONSTARTUP|PYTHONHOME|PERL5OPT|RUBYOPT|JAVA_TOOL_OPTIONS|BASH_ENV|ENV|(?:HTTPS?|ALL)_PROXY|"
    r"NPM_CONFIG_\w*REGISTRY|(?:PIP|UV)_(?:EXTRA_)?INDEX_URL|UV_DEFAULT_INDEX|UV_INDEX)$",
    re.I,
)


def loads_code(name: Any, value: Any) -> bool:
    if str(name).upper() == "ENV":  # a startup file for sh, or just "production"
        return name == "ENV" and "/" in str(value)
    return bool(CODE_ENV.match(str(name)))
