"""Safe file access under a scanned root. Never follows a symlink out of the root."""
from __future__ import annotations

import hashlib
import os
import re
from typing import Iterator, List, Optional, Tuple

MAX_READ = 2 * 1024 * 1024   # files larger than this are not parsed
MAX_DEPTH = 24
MAX_HASH = 64 * 1024 * 1024   # scripts larger than this are not hashed, so they cannot be approved
SKIP_DIRS = {
    # installed dependencies and caches only; build, vendor and bin folders ARE walked
    ".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache", ".pytest_cache", "site-packages",
}
# directories that hold agent configuration; walked even though they start with a dot
AGENT_DIRS = {".claude", ".gemini", ".cursor", ".vscode", ".github", ".devcontainer", ".windsurf", ".codex", ".roo", ".kiro", ".clinerules", ".opencode"}



def in_agent_dir(rel: str) -> bool:
    """The path is, or is below, an agent config folder (.github does not count). Case does not
    matter: on macOS and Windows `.Claude` is the same folder."""
    return any(p.lower() in AGENT_DIRS and p.lower() != ".github" for p in rel.split("/"))


class Repo:
    def __init__(self, root: str):
        self.root = os.path.realpath(root)
        self.base = ""            # folder the current config file belongs to (set by the engine)
        self.too_deep = 0         # folders skipped because of MAX_DEPTH

    def resolve(self, script: str) -> Optional[str]:
        """Repo-relative path of a script named in a config: next to the config's project folder, or at the root."""
        script = re.sub(r"^(?:\./)+", "", script.replace("\\", "/"))
        for cand in ([self.base + "/" + script] if self.base else []) + [script]:
            cand = os.path.normpath(cand).replace(os.sep, "/")
            if not cand.startswith("../") and self.exists(cand):
                return cand
        return None

    def sha256(self, rel: str) -> Optional[str]:
        """Content hash with line endings normalised (a Windows checkout must match). None = could not hash."""
        p = self.abs(rel)
        if not os.path.isfile(p) or not self.inside(p):
            return None
        try:
            if os.path.getsize(p) > MAX_HASH:
                return None
            with open(p, "rb") as fh:
                return hashlib.sha256(fh.read().replace(b"\r\n", b"\n")).hexdigest()
        except OSError:
            return None

    def rel(self, path: str) -> str:
        return os.path.relpath(path, self.root).replace(os.sep, "/")

    def abs(self, rel: str) -> str:
        return os.path.join(self.root, *rel.split("/"))

    def inside(self, path: str) -> bool:
        real = os.path.realpath(path)
        return real == self.root or real.startswith(self.root + os.sep)

    def is_symlink(self, rel: str) -> bool:
        """True if the path or any parent below the root is a symlink."""
        cur = self.root
        for part in rel.split("/"):
            cur = os.path.join(cur, part)
            if os.path.islink(cur):
                return True
        return False

    def exists(self, rel: str) -> bool:
        p = self.abs(rel)
        return os.path.isfile(p) and self.inside(p)

    def size(self, rel: str) -> int:
        try:
            return os.path.getsize(self.abs(rel))
        except OSError:
            return -1

    def read_bytes(self, rel: str, limit: int = MAX_READ) -> Optional[bytes]:
        p = self.abs(rel)
        if not os.path.isfile(p) or not self.inside(p):
            return None
        try:
            if os.path.getsize(p) > limit:
                return None
            with open(p, "rb") as fh:
                return fh.read(limit + 1)[:limit]
        except OSError:
            return None

    def read_text(self, rel: str) -> Optional[str]:
        data = self.read_bytes(rel)
        if data is None:
            return None
        return data.decode("utf-8", errors="replace")

    def git_blob_sha1(self, rel: str, limit: int = 16 * 1024 * 1024) -> Optional[str]:
        """The hash GitHub shows for a file (git blob SHA-1), computed without git."""
        p = self.abs(rel)
        if not os.path.isfile(p) or not self.inside(p):
            return None
        try:
            size = os.path.getsize(p)
            if size > limit:
                return None
            h = hashlib.sha1()
            h.update(b"blob " + str(size).encode() + b"\0")
            with open(p, "rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    h.update(chunk)
            return h.hexdigest()
        except OSError:
            return None

    def walk(self, start: str = "") -> Iterator[Tuple[str, List[str], List[str]]]:
        """Yield (rel_dir, dirnames, filenames). Symlinked directories are not entered.

        `start` walks the target of an in-repository symlink under the link's own name."""
        top = os.path.realpath(self.abs(start)) if start else self.root
        for cur, dirs, files in os.walk(top, followlinks=False):
            sub = os.path.relpath(cur, top).replace(os.sep, "/")
            rel = start if sub == "." else (start + "/" + sub if start else sub)
            depth = 0 if not rel else rel.count("/") + 1
            keep = []
            for d in sorted(dirs):
                # nothing is skipped inside an agent folder: `.claude/skills/node_modules/x` is still a skill
                if d in SKIP_DIRS and not in_agent_dir(rel):
                    continue
                if depth >= MAX_DEPTH:
                    self.too_deep += 1
                    continue
                keep.append(d)
            # os.walk lists symlinked dirs in `dirs` but does not enter them; keep them
            # visible to scanners (a symlinked .claude is itself a finding).
            dirs[:] = [d for d in keep if not os.path.islink(os.path.join(cur, d))]
            yield rel, keep, sorted(files)


def line_of(text: str, needle: str) -> int:
    if not needle:
        return 0
    idx = text.find(needle)
    if idx < 0:
        # JSON escapes quotes and backslashes; try the escaped form
        import json
        idx = text.find(json.dumps(needle)[1:-1])
    return text.count("\n", 0, idx) + 1 if idx >= 0 else 0
