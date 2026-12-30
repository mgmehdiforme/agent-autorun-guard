"""Output formats: text, json, sarif, github annotations."""
from __future__ import annotations

import json
import os
import sys
from typing import Dict, List

from . import __version__
from .model import RANK, Finding, safe

COLORS = {"critical": "\033[1;97;41m", "high": "\033[1;31m", "review": "\033[1;33m", "info": "\033[36m", "ok": "\033[1;32m", "dim": "\033[2m", "bold": "\033[1m", "off": "\033[0m"}
LABEL = {"critical": "MALWARE", "high": "HIGH", "review": "REVIEW", "info": "INFO"}


def use_color(stream, mode: str) -> bool:
    if mode == "always":
        return True
    if mode == "never" or os.environ.get("NO_COLOR"):
        return False
    return hasattr(stream, "isatty") and stream.isatty()


def _clip(text: str, n: int = 160) -> str:
    return safe(" ".join(text.split()), n)


def counts(findings: List[Finding]) -> Dict[str, int]:
    c = {"critical": 0, "high": 0, "review": 0, "info": 0, "approved": 0}
    for f in findings:
        if f.approved:
            c["approved"] += 1
        else:
            c[f.severity] += 1
    return c


def text(findings: List[Finding], root_label: str, stale: List[dict], fail_on: str, color: bool, verbose: bool = False, foreign: int = 0) -> str:
    def c(name: str, s: str) -> str:
        return COLORS[name] + s + COLORS["off"] if color else s

    lines: List[str] = []
    open_items = [f for f in findings if not f.approved and (verbose or f.severity != "info")]
    lines.append(c("bold", "agent-autorun-guard %s" % __version__) + "  " + safe(root_label))
    lines.append("")
    if not open_items:
        n = counts(findings)
        if n["approved"]:
            lines.append(c("ok", "✔ Nothing new.") + " %d auto-run item%s, all read and approved in the lock." % (n["approved"], "" if n["approved"] == 1 else "s"))
        elif n["info"]:
            lines.append(c("ok", "✔ Nothing that needs a review.") + " %d informational item%s: add -v to read %s." % (n["info"], "" if n["info"] == 1 else "s", "it" if n["info"] == 1 else "them"))
        else:
            lines.append(c("ok", "✔ No auto-run agent or editor config found in the places this tool checks."))
    for f in open_items:
        where = safe(f.file) + (":%d" % f.line if f.line else "")
        lines.append("%s  %s  %s" % (c(f.severity, "%-7s" % LABEL[f.severity]), c("bold", f.title), c("dim", f.rule)))
        lines.append("         %s" % where)
        if f.evidence:
            lines.append("         › %s" % _clip(f.evidence))
        if f.why:
            lines.append("         %s" % _clip(f.why, 400))
        if f.fix:
            lines.append("         " + c("dim", "fix: " + _clip(f.fix, 300)))
        lines.append("         " + c("dim", "id: " + f.fingerprint[:12]))
        lines.append("")
    n = counts(findings)
    hidden_info = 0 if verbose else n["info"]
    summary = "%d malware indicator%s · %d high · %d to review · %d approved" % (
        n["critical"], "" if n["critical"] == 1 else "s", n["high"], n["review"], n["approved"])
    if hidden_info:
        summary += " · %d info (use -v)" % hidden_info
    lines.append(summary)
    if foreign:
        lines.append(c("review", "%d item%s approved by this repository's own lock, not by you." % (foreign, " is" if foreign == 1 else "s are")) + " Read them, then: agent-autorun-guard trust")
    if stale:
        lines.append(c("dim", "%d approval%s in the lock no longer match%s anything (run `approve` to prune)." % (len(stale), "" if len(stale) == 1 else "s", "es" if len(stale) == 1 else "")))
    blocking = [f for f in findings if not f.approved and RANK[f.severity] >= RANK[fail_on]]
    if blocking:
        if n["critical"]:
            lines.append(c("critical", " DO NOT OPEN THIS FOLDER IN AN AGENT OR AN EDITOR. "))
        else:
            lines.append(c("high" if n["high"] else "review", "✖ %d item%s need%s a person to read %s before an agent opens this folder." % (
                len(blocking), "" if len(blocking) == 1 else "s", "s" if len(blocking) == 1 else "", "it" if len(blocking) == 1 else "them")))
            lines.append(c("dim", "  Read %s, then: agent-autorun-guard approve" % ("it" if len(blocking) == 1 else "them") + (" --include-high" if n["high"] else "")))
    return "\n".join(lines) + "\n"


def as_json(findings: List[Finding], root_label: str, stale: List[dict], fail_on: str, foreign: int = 0) -> str:
    blocking = [f for f in findings if not f.approved and RANK[f.severity] >= RANK[fail_on]]
    return json.dumps({
        "tool": "agent-autorun-guard",
        "version": __version__,
        "root": root_label,
        "summary": counts(findings),
        "blocking": len(blocking),
        "findings": [f.to_dict() for f in findings],
        "stale_approvals": stale,
        "approved_by_untrusted_lock": foreign,
    }, indent=2) + "\n"


def _gh_escape(s: str, prop: bool = False) -> str:
    s = s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    if prop:
        s = s.replace(":", "%3A").replace(",", "%2C")
    return s


def github(findings: List[Finding], fail_on: str) -> str:
    out = []
    for f in findings:
        if f.approved or f.severity == "info":
            continue
        level = "error" if RANK[f.severity] >= RANK[fail_on] else "warning"
        msg = "%s › %s — %s (id %s)" % (f.title, _clip(f.evidence, 200), _clip(f.why, 300), f.fingerprint[:12])
        out.append("::%s file=%s,line=%d,title=%s::%s" % (
            level, _gh_escape(safe(f.file), True), f.line or 1, _gh_escape("%s %s" % (f.rule, LABEL[f.severity]), True), _gh_escape(msg)))
    return "\n".join(out) + ("\n" if out else "")


def sarif(findings: List[Finding]) -> str:
    rules: Dict[str, dict] = {}
    results = []
    level = {"critical": "error", "high": "error", "review": "warning", "info": "note"}
    for f in findings:
        rules.setdefault(f.rule, {"id": f.rule, "name": f.rule, "shortDescription": {"text": f.title}, "helpUri": "https://github.com/mgmehdiforme/agent-autorun-guard#rules"})
        res = {
            "ruleId": f.rule,
            "level": level[f.severity],
            "message": {"text": "%s: %s. %s" % (f.title, _clip(f.evidence, 300), f.why)},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file}, "region": {"startLine": max(f.line, 1)}}}],
            "partialFingerprints": {"agentAutorunGuard/v1": f.fingerprint},
        }
        if f.approved:
            res["suppressions"] = [{"kind": "external", "justification": "approved in .agent-autorun.lock.json"}]
        results.append(res)
    doc = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{"tool": {"driver": {"name": "agent-autorun-guard", "version": __version__, "informationUri": "https://github.com/mgmehdiforme/agent-autorun-guard", "rules": list(rules.values())}}, "results": results}],
    }
    return json.dumps(doc, indent=2) + "\n"


def emit(s: str, stream=None) -> None:
    stream = stream or sys.stdout
    try:
        stream.write(s)
    except UnicodeEncodeError:
        stream.write(s.encode("ascii", "replace").decode("ascii"))
