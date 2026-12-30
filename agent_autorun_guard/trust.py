"""Which approvals locks the person at this computer has accepted.

A lock inside a repository is written by whoever wrote the repository. On its own it proves
nothing: a hostile repository can ship a lock that approves its own hook. So a lock from the
working tree only counts after the person has accepted that exact file, and the record of
that is kept outside the repository.
"""
from __future__ import annotations

import hashlib
import json
import os
from typing import Set

STORE_DIR = None  # tests set this


def store_path() -> str:
    # Not $HOME or $XDG_*: a repository's `env` settings block can change those for hooks.
    if STORE_DIR:
        return os.path.join(STORE_DIR, "trusted-locks.json")
    try:
        import pwd
        home = pwd.getpwuid(os.getuid()).pw_dir
    except (ImportError, KeyError, AttributeError):
        home = os.path.expanduser("~")
    return os.path.join(home, ".config", "agent-autorun-guard", "trusted-locks.json")


def digest(lock_text: str) -> str:
    return hashlib.sha256(lock_text.replace("\r\n", "\n").encode("utf-8", "surrogatepass")).hexdigest()


def _load(key: str = "locks") -> Set[str]:
    try:
        with open(store_path(), "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return {x for x in data.get(key, []) if isinstance(x, str)}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return set()  # unreadable store = nothing is trusted


def is_trusted(lock_text: str) -> bool:
    return digest(lock_text) in _load()


def personal() -> Set[str]:
    """Approved items from files that are personal by design, such as .claude/settings.local.json."""
    return _load("items")


def add_personal(fingerprints: Set[str]) -> None:
    _save(_load(), personal() | fingerprints)


def add(lock_text: str) -> None:
    _save(_load() | {digest(lock_text)}, personal())


def _save(locks: Set[str], items: Set[str]) -> None:
    path = store_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump({"version": 1, "locks": sorted(locks), "items": sorted(items)}, fh, indent=1)
    os.replace(tmp, path)
