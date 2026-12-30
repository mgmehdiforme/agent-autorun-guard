"""Finding model shared by every scanner."""
from __future__ import annotations

import hashlib
import os
import tempfile
from dataclasses import dataclass, field
from typing import Dict, List


def write_new(path: str, body: str) -> None:
    """Write a file without following a link the scanned repository may have planted at `path`,
    in a folder above it, or at a guessable temp name."""
    parent = os.path.dirname(path) or "."
    cur = path if os.path.isabs(path) else os.path.join(".", path)
    while cur not in ("", ".", os.sep):
        if os.path.islink(cur) and (cur.rstrip(os.sep) == path or not os.path.isabs(path)):
            raise OSError("%s is a symlink; refusing to write through it" % safe(cur, 200))
        cur = os.path.dirname(cur)
    fd, tmp = tempfile.mkstemp(dir=parent, prefix=".aag-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", errors="backslashreplace", newline="\n") as fh:
            fh.write(body)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def safe(text: str, limit: int = 0) -> str:
    """Make untrusted text safe to print: one line, no control, bidi or lone-surrogate characters."""
    out = "".join(ch if ch.isprintable() else (" " if ch in "\r\n\t" else "\\u%04x" % ord(ch)) for ch in str(text))
    return out if not limit or len(out) <= limit else out[: limit - 1] + "…"


# Ordered from least to most severe.
SEVERITIES = ("info", "review", "high", "critical")
RANK = {name: i for i, name in enumerate(SEVERITIES)}


@dataclass
class Finding:
    rule: str            # stable id, e.g. AAG101
    severity: str        # info | review | high | critical
    file: str            # posix path relative to the scanned root
    title: str           # one line, what will happen
    evidence: str = ""   # the exact command / value / text (truncated for display only)
    why: str = ""        # why it matters
    fix: str = ""        # what to do
    line: int = 0        # 1-based, 0 = unknown
    tags: List[str] = field(default_factory=list)
    approved: bool = False
    bind: str = ""       # hash of everything else the approval depends on (config file, scripts); set by the engine
    bindable: bool = True
    cwds: List[str] = field(default_factory=list)  # working folders the config sets for the command

    def __post_init__(self) -> None:
        # names chosen by the repository end up in titles
        self.title = safe(self.title, 220)

    @property
    def approvable(self) -> bool:
        # Known-malware indicators, and items whose content could not be hashed, can never be approved.
        return self.severity != "critical" and self.bindable

    @property
    def fingerprint(self) -> str:
        """Identity of the finding for the approvals lock.

        It covers the rule, the severity, the file, the full evidence and `bind`: the
        content of the config file and of the repository scripts the command names. An
        approval therefore stops matching when any of them changes.
        """
        raw = "\x1f".join((self.rule, self.severity, self.file, self.evidence, self.bind))
        return hashlib.sha256(raw.encode("utf-8", "surrogatepass")).hexdigest()

    def to_dict(self) -> Dict[str, object]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "title": self.title,
            "evidence": self.evidence,
            "why": self.why,
            "fix": self.fix,
            "tags": list(self.tags),
            "approved": self.approved,
            "fingerprint": self.fingerprint,
        }


def worst(findings: List[Finding]) -> str:
    level = "info"
    for f in findings:
        if RANK[f.severity] > RANK[level]:
            level = f.severity
    return level
