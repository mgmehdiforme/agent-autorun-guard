"""What an approval depends on besides the command line itself.

The first design parsed the command to find "the script". That lost against `timeout 10 bash s.sh`,
`npm --prefix web run x`, `node ./server` and many more. This one does not parse: every word in
the command that is the name of something in the repository is part of the approval.
"""
from __future__ import annotations

import glob
import hashlib
import json
import os
import re
from typing import Dict, List, Optional, Set

from . import commands
from .walk import SKIP_DIRS, Repo, in_agent_dir

WORD = re.compile(r"[\w@.+~*?\[\]-]+(?:/[\w@.+~*?\[\]-]+)*")
MAX_PARTS = 400
MAX_WORDS = 4000
MAX_FOLDER = 200
# commands that execute the files they are given, as opposed to a formatter that reads them
RUNS_FILES = re.compile(r"(?<![\w./-])(?:[\w./-]*/)?(?:sh|bash|zsh|dash|ksh|fish|source|run-parts|python[\d.]*|node|bun|deno|tsx|ts-node|ruby|perl|php|pwsh|powershell|do|xargs|exec|eval)(?![\w/.-])")
MOVES = re.compile(r"(?:(?<![\w-])cd|-C|--prefix|--directory|--cwd|--dir)[ =]+[\"']?([^\s\"';&|]+)")
DOCS = re.compile(r"\.(?:md|txt|rst|html?|css|png|jpe?g|svg|csv|lock)$", re.I)
# what a tool runs when it is pointed at a folder, or started in one
ENTRY = re.compile(r"^(?:index|main|cli|app|server|__main__|__init__)\.\w{1,4}$", re.I)
TASK_FILES = ("package.json", "Makefile", "makefile", "GNUmakefile", "justfile", "Justfile", "Taskfile.yml", "Taskfile.yaml", "deno.json", "deno.jsonc", "pyproject.toml", "Rakefile", "composer.json")
SOURCES = (".npmrc", ".yarnrc", ".yarnrc.yml", ".pnpmfile.cjs", "bunfig.toml", "uv.toml", "pip.conf")
TASK_TOOLS = re.compile(r"(?<![\w./-])(?:npm|pnpm|yarn|bun|make|gmake|just|task|deno|rake|composer|poetry|hatch|pdm|uv|npx|bunx|uvx|pipx|turbo|nx)(?![\w/-])")


def _inside(repo: Repo, path: str) -> Optional[str]:
    path = os.path.normpath(path).replace(os.sep, "/")
    if path.startswith("../") or path in ("..", ".") or os.path.isabs(path):
        return None
    full = repo.abs(path)
    return path if os.path.exists(full) and repo.inside(full) else None


def _task_hash(repo: Repo, rel: str) -> Optional[str]:
    """For package.json only the scripts count, so a dependency update does not ask again."""
    if rel.endswith("package.json"):
        try:
            data = json.loads(repo.read_text(rel) or "")
            keep = {k: data.get(k) for k in ("scripts", "main", "bin", "exports", "workspaces")}
            return hashlib.sha256(json.dumps(keep, sort_keys=True).encode()).hexdigest()
        except (ValueError, AttributeError, RecursionError):
            pass
    return repo.sha256(rel)


def _folder_hash(repo: Repo, rel: str) -> Optional[str]:
    """One digest over a folder the command points at. None when it is too big to stand for one script."""
    h, n = hashlib.sha256(), 0
    for cur, dirs, files in os.walk(repo.abs(rel)):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not os.path.islink(os.path.join(cur, d)))
        for name in sorted(files):
            n += 1
            path = repo.rel(os.path.join(cur, name))
            digest = repo.sha256(path) if n <= MAX_FOLDER else None
            if digest is None:
                return None
            h.update(("%s=%s\n" % (path, digest)).encode("utf-8", "surrogatepass"))
    return h.hexdigest()


def parts(repo: Repo, command: str, cwds: List[str]) -> Optional[Dict[str, Optional[str]]]:
    """{repo path: content hash} for everything the command names. None = too much to bind."""
    words = set(WORD.findall(command)) | set(commands._tokens(command[:commands.MAX_COMMAND]))
    if len(words) > MAX_WORDS:
        return None
    # `python3 -m tools.fmt`, and `--config=x` style words
    words |= {w.replace(".", "/") for w in words if re.match(r"^\w+(?:\.\w+)+$", w)} | {w.lstrip("/") for w in words}
    words |= {w.replace("\\", "/") for w in words}
    ordered = sorted(w for w in words if w and len(w) < 400 and "\x00" not in w)
    runs = bool(RUNS_FILES.search(command))
    moved_to = {m.group(1).strip("/") for m in MOVES.finditer(command)}
    named: Set[str] = set()
    bases: Set[str] = {"", repo.base} | {c.strip("/") for c in cwds}
    todo = sorted(bases)
    while todo:  # until no new folder is found: `cd web && cd app && node s.js`
        b = todo.pop(0)
        for w in ordered:
            hit = _inside(repo, os.path.join(b, w))
            if hit and hit not in bases and os.path.isdir(repo.abs(hit)):
                bases.add(hit)
                todo.append(hit)
                if w.strip("/") not in moved_to or in_agent_dir(hit):
                    named.add(hit)
        if len(bases) > 60:
            return None
    out: Dict[str, Optional[str]] = {}
    tool = bool(TASK_TOOLS.search(command))
    for b in sorted(bases):
        top = repo.abs(b) if b else repo.root
        if not os.path.isdir(top):
            continue
        names = list(ordered)
        if b not in ("", repo.base):
            names += sorted(n for n in os.listdir(top) if ENTRY.match(n) or n == "package.json")
            if runs and b in named:
                digest = _folder_hash(repo, b)
                # too big to hash: refuse the approval for an agent folder; elsewhere (`x.py src`) only
                # the entry files count, which the README says
                if digest or in_agent_dir(b):
                    out[b + "/"] = digest
        for w in names:
            if re.search(r"[*?\[]", w):
                if runs:  # `bash scripts/*.sh`, but not `eslint src/*.ts`
                    hits = sorted(glob.glob(os.path.join(glob.escape(top), w)))
                    if len(hits) > MAX_PARTS:
                        return None
                    for g in hits:
                        hit = _inside(repo, os.path.relpath(g, repo.root))
                        if hit and os.path.isfile(repo.abs(hit)):
                            out[hit] = repo.sha256(hit)
                continue
            for c in (w, w + ".py", w + ".js", w + ".ts"):
                hit = _inside(repo, os.path.join(b, c))
                if hit and os.path.isfile(repo.abs(hit)) and (runs or not DOCS.search(hit)):
                    out[hit] = _task_hash(repo, hit) if os.path.basename(hit) in TASK_FILES else repo.sha256(hit)
        if tool:
            for n in TASK_FILES + SOURCES:
                hit = _inside(repo, os.path.join(b, n))
                if hit and os.path.isfile(repo.abs(hit)):
                    out[hit] = _task_hash(repo, hit)
        if len(out) > MAX_PARTS:
            return None
    # a script that does not exist yet is part of the identity too: when it appears, ask again
    for s in commands.repo_scripts(command):
        if not repo.resolve(s):
            out.setdefault("missing:" + s, "missing")
    return out
