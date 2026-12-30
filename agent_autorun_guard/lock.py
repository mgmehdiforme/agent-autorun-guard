"""The approvals lock: which auto-run entries a person has read and accepted."""
from __future__ import annotations

import json
import os
import re
import subprocess
from typing import Dict, List, Optional, Tuple

from .model import Finding, write_new

LOCK_NAME = ".agent-autorun.lock.json"
_REF_OK = re.compile(r"^[A-Za-z0-9][\w./@^~-]{0,200}$")


class LockError(Exception):
    pass


def parse(text: str) -> Dict[str, dict]:
    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise LockError("lock file is not valid JSON: %s" % str(exc)[:200])
    if not isinstance(data, dict) or not isinstance(data.get("approved", []), list):
        raise LockError("lock file has an unexpected shape")
    out: Dict[str, dict] = {}
    for item in data.get("approved", []):
        if isinstance(item, dict) and isinstance(item.get("fingerprint"), str) and re.fullmatch(r"[0-9a-f]{64}", item["fingerprint"]):
            out[item["fingerprint"]] = item
    return out


def load(root: str, lock_path: Optional[str] = None) -> Dict[str, dict]:
    path = lock_path or os.path.join(root, LOCK_NAME)
    text = read(path)
    return {} if text is None else parse(text)


def read(path: str) -> Optional[str]:
    """The lock text, or None when there is no lock. Refuses symlinks, dangling ones included."""
    if os.path.islink(path):
        raise LockError("%s is a symlink; refusing to use it" % LOCK_NAME)
    if not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read()
    except (OSError, UnicodeDecodeError) as exc:
        raise LockError("could not read the lock: %s" % exc)


def load_from_ref(root: str, ref: str) -> Dict[str, dict]:
    """Read the lock from another git ref (the PR's base branch), so a pull request
    cannot approve its own changes by editing the lock in the same PR."""
    if not _REF_OK.match(ref) or ".." in ref:
        raise LockError("unsafe git ref: %r" % ref)
    try:
        prefix = subprocess.run(
            ["git", "-C", root, "rev-parse", "--show-prefix"],
            capture_output=True, text=True, timeout=30, check=True,
        ).stdout.strip()
        res = subprocess.run(
            ["git", "-C", root, "show", "--no-textconv", "%s:%s%s" % (ref, prefix, LOCK_NAME)],
            capture_output=True, text=True, timeout=30,
        )
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise LockError("could not read the lock from %s: %s" % (ref, exc))
    if res.returncode != 0:
        err = res.stderr.strip()
        if "does not exist" in err or "exists on disk, but not in" in err or "path '" in err:
            return {}  # no lock on the base branch: nothing is approved yet
        raise LockError("could not read the lock from %s: %s" % (ref, err[:200]))
    return parse(res.stdout)


def apply(findings: List[Finding], approved: Dict[str, dict]) -> List[dict]:
    """Mark approved findings. Returns the stale approvals (no longer match anything)."""
    live = set()
    for f in findings:
        if f.approvable and f.fingerprint in approved:
            f.approved = True
            live.add(f.fingerprint)
    return [v for k, v in approved.items() if k not in live]


def is_personal(f: Finding) -> bool:
    """Files that are meant to stay out of git. Their approvals would break the shared lock for everyone else."""
    return f.file.split("/")[-1].lower() in ("settings.local.json", "claude.local.md")


def apply_personal(findings: List[Finding], items) -> None:
    for f in findings:
        if f.approvable and is_personal(f) and f.fingerprint in items:
            f.approved = True


def build(findings: List[Finding], previous: Dict[str, dict], include_high: bool, only: Optional[List[str]] = None, prune: bool = True) -> Tuple[dict, List[Finding], List[Finding]]:
    """Return (lock document, newly approved, refused)."""
    entries: Dict[str, dict] = {}
    added: List[Finding] = []
    refused: List[Finding] = []
    current = {f.fingerprint: f for f in findings}
    for fp, item in previous.items():
        if fp in current and current[fp].approvable:
            entries[fp] = item
        elif not prune:
            entries[fp] = item
    for f in findings:
        if f.severity == "info" or f.fingerprint in entries:
            continue
        if only and not any(f.fingerprint.startswith(o) for o in only):
            continue
        if not f.approvable or (f.severity == "high" and not include_high):
            refused.append(f)
            continue
        entries[f.fingerprint] = {
            "fingerprint": f.fingerprint,
            "rule": f.rule,
            "severity": f.severity,
            "file": f.file,
            "what": f.title,
            "evidence": f.evidence[:300],
        }
        added.append(f)
    doc = {
        "version": 1,
        "tool": "agent-autorun-guard",
        "note": "Each entry is an auto-run agent config item that a person has read and accepted. A changed config file, command or script gets a new fingerprint and needs a new approval. Review changes to this file like code.",
        "approved": sorted(entries.values(), key=lambda e: (e.get("file", ""), e.get("rule", ""), e["fingerprint"])),
    }
    return doc, added, refused


def write(root: str, doc: dict, lock_path: Optional[str] = None) -> str:
    path = lock_path or os.path.join(root, LOCK_NAME)
    if os.path.islink(path):
        raise LockError("%s is a symlink; refusing to write through it" % LOCK_NAME)
    try:
        write_new(path, json.dumps(doc, indent=2) + "\n")  # ASCII only: evidence may not encode
    except OSError as exc:
        raise LockError("could not write the lock: %s" % exc)
    return path
