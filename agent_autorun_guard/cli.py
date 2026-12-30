"""Command line: scan, approve, demo, hook."""
from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional

from . import __version__, engine, gitsafe, lock, report, trust
from .model import RANK, Finding, safe, write_new

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="agent-autorun-guard",
        description="See what a repository will run through your AI coding agent before you open it. Reads files only; never executes anything from the scanned folder.",
    )
    p.add_argument("--version", action="version", version="agent-autorun-guard " + __version__)
    sub = p.add_subparsers(dest="cmd")

    s = sub.add_parser("scan", help="scan a folder (default: the current one) or a remote repository")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("--git", metavar="URL", help="shallow-clone this https repository to a temp folder and scan it (hooks, LFS and submodules off)")
    s.add_argument("--format", choices=("text", "json", "sarif", "github"), default="text")
    s.add_argument("--output", "-o", metavar="FILE", help="write the report to a file instead of stdout")
    s.add_argument("--fail-on", choices=("review", "high", "critical"), default="review", help="lowest unapproved severity that makes the exit code 1 (default: review)")
    s.add_argument("--lock", metavar="FILE", help="approvals lock to use (default: <path>/.agent-autorun.lock.json)")
    s.add_argument("--lock-ref", metavar="REF", help="read the lock from this git ref instead of the working tree, e.g. origin/main in a pull request")
    s.add_argument("--trust-lock", action="store_true", help="accept the lock in the scanned folder for this run (for CI on a branch only your team can push to)")
    s.add_argument("--no-lock", action="store_true", help="ignore approvals")
    s.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    s.add_argument("-v", "--verbose", action="store_true", help="also show info-level items")

    a = sub.add_parser("approve", help="record the current auto-run items as read and accepted")
    a.add_argument("path", nargs="?", default=".")
    a.add_argument("--include-high", action="store_true", help="also approve high-severity items (malware indicators can never be approved)")
    a.add_argument("--only", action="append", metavar="ID", help="approve only items whose id starts with this (repeatable)")
    a.add_argument("--lock", metavar="FILE")
    a.add_argument("--keep-stale", action="store_true", help="keep approvals that no longer match anything")

    t = sub.add_parser("trust", help="accept the approvals lock a teammate committed: shows what it approves and records it for you, outside the repository")
    t.add_argument("path", nargs="?", default=".")
    t.add_argument("--yes", action="store_true", help="record it; without this flag the command only shows what the lock approves")

    d = sub.add_parser("demo", help="build three throwaway repositories in a temp folder and scan them (offline, nothing is executed)")
    d.add_argument("--color", choices=("auto", "always", "never"), default="auto")

    h = sub.add_parser("hook", help="Claude Code hook entry point (used by the plugin)")
    h.add_argument("event", choices=("pre", "session"))
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.cmd:
        parser.print_help()
        return EXIT_ERROR
    try:
        if args.cmd == "scan":
            return cmd_scan(args)
        if args.cmd == "approve":
            return cmd_approve(args)
        if args.cmd == "trust":
            return cmd_trust(args)
        if args.cmd == "demo":
            from . import demo
            return demo.run(report.use_color(sys.stdout, args.color))
        if args.cmd == "hook":
            from . import hook
            return hook.run(args.event)
    except (lock.LockError, gitsafe.CloneError) as exc:
        sys.stderr.write("agent-autorun-guard: %s\n" % exc)
        return EXIT_ERROR
    except KeyboardInterrupt:
        return EXIT_ERROR
    return EXIT_ERROR


def cmd_scan(args) -> int:
    tmp = None
    if args.git:
        tmp, root = gitsafe.clone(args.git)
        label = args.git
    else:
        root = args.path
        label = os.path.abspath(root)
        if not os.path.isdir(root):
            sys.stderr.write("agent-autorun-guard: not a folder: %s\n" % root)
            return EXIT_ERROR
    try:
        findings = engine.scan(root)
        stale: List[dict] = []
        foreign = 0
        if not args.no_lock:
            # a lock inside a freshly cloned stranger's repo is the stranger's opinion, not yours
            if args.git and not args.lock:
                approved = {}
            elif args.lock_ref:
                approved = lock.load_from_ref(root, args.lock_ref)
            elif args.lock or args.trust_lock:
                approved = lock.load(root, args.lock)
            else:
                # the repository wrote this lock; it counts only once this person accepted it
                text = lock.read(os.path.join(root, lock.LOCK_NAME))
                approved = lock.parse(text) if text is not None else {}
                if text is not None and not trust.is_trusted(text):
                    foreign = sum(1 for f in findings if f.approvable and f.severity != "info" and f.fingerprint in approved)
                    approved = {}
            stale = lock.apply(findings, approved)
            if not args.git and not args.lock_ref:
                lock.apply_personal(findings, trust.personal())
            if not args.git and not args.lock:
                findings += _lock_leftovers(root, findings)
        if args.format == "json":
            body = report.as_json(findings, label, stale, args.fail_on, foreign)
        elif args.format == "sarif":
            body = report.sarif(findings)
        elif args.format == "github":
            body = report.github(findings, args.fail_on)
        else:
            stream = sys.stdout if not args.output else None
            body = report.text(findings, label, stale, args.fail_on, report.use_color(stream, args.color) if stream else args.color == "always", args.verbose, foreign)
        if args.output:
            try:
                write_new(args.output, body)
            except OSError as exc:
                sys.stderr.write("agent-autorun-guard: could not write the report: %s\n" % exc)
                return EXIT_ERROR
        else:
            report.emit(body)
        blocking = [f for f in findings if not f.approved and RANK[f.severity] >= RANK[args.fail_on]]
        return EXIT_FINDINGS if blocking else EXIT_OK
    finally:
        if tmp is not None:
            tmp.cleanup()


def _lock_leftovers(root: str, findings: List[Finding]) -> List[Finding]:
    """An approval that matches nothing may be waiting for a hook that arrives later, so a lock
    must match the repository exactly. Checked on the working tree, also with --lock-ref."""
    text = lock.read(os.path.join(root, lock.LOCK_NAME))
    extra = set(lock.parse(text)) - {f.fingerprint for f in findings} if text is not None else set()
    if not extra:
        return []
    f = Finding(rule="AAG006", severity="review", file=lock.LOCK_NAME, title="The lock holds %d approval%s for something that is not in the repository" % (len(extra), "" if len(extra) == 1 else "s"),
                evidence=", ".join(sorted(x[:12] for x in extra))[:300], why="It is left over from a removed item, or it waits to approve an item that is added later.",
                fix="Run `agent-autorun-guard approve` to rewrite the lock from what is really here.")
    f.bindable = False
    return [f]


def cmd_approve(args) -> int:
    root = args.path
    if not os.path.isdir(root):
        sys.stderr.write("agent-autorun-guard: not a folder: %s\n" % root)
        return EXIT_ERROR
    findings = engine.scan(root)
    text = lock.read(args.lock or os.path.join(root, lock.LOCK_NAME))
    if text is not None and not args.lock and lock.parse(text) and not trust.is_trusted(text):
        raise lock.LockError("this folder already has a lock you have not accepted. Read it with `trust`, or delete it, before you add to it")
    previous = lock.parse(text) if text is not None else {}
    own = [f for f in findings if lock.is_personal(f)]
    doc, added, refused = lock.build([f for f in findings if not lock.is_personal(f)], previous, args.include_high, args.only, prune=not args.keep_stale)
    mine, added2, refused2 = lock.build(own, {}, args.include_high, args.only)
    if added2:
        trust.add_personal({e["fingerprint"] for e in mine["approved"]})
        sys.stdout.write("%d item%s in personal files (settings.local.json) approved for you only, not in the lock.\n" % (len(added2), "" if len(added2) == 1 else "s"))
    refused = refused + refused2
    path = lock.write(root, doc, args.lock)
    if not args.lock:
        trust.add(lock.read(path) or "")
    out = sys.stdout
    for f in added:
        out.write("approved  %s  %s\n          › %s\n" % (f.fingerprint[:12], f.title, report._clip(f.evidence)))
    for f in refused:
        why = ("malware indicator: can never be approved" if f.severity == "critical" else "it could not be checked completely") if not f.approvable else "high severity: read it, then pass --include-high"
        out.write("REFUSED   %s  %s (%s)\n          › %s\n" % (f.fingerprint[:12], f.title, why, report._clip(f.evidence)))
    out.write("%d approved now, %d in the lock, %d refused → %s\n" % (len(added), len(doc["approved"]), len(refused), path))
    out.write("Commit the lock and have changes to it reviewed like code.\n")
    return EXIT_FINDINGS if refused else EXIT_OK


def cmd_trust(args) -> int:
    root = args.path
    text = lock.read(os.path.join(root, lock.LOCK_NAME))
    if text is None:
        sys.stderr.write("agent-autorun-guard: no %s in %s\n" % (lock.LOCK_NAME, safe(root)))
        return EXIT_ERROR
    approved = lock.parse(text)
    hits = [f for f in engine.scan(root) if f.approvable and f.fingerprint in approved]
    for f in hits:
        sys.stdout.write("%-6s  %s  %s\n          › %s\n" % (report.LABEL[f.severity], safe(f.file), f.title, report._clip(f.evidence, 400)))
    extra = len(approved) - len({f.fingerprint for f in hits})
    if extra:
        sys.stdout.write("REFUSED: %d more approval%s in this lock match%s nothing in the repository. A lock like that can approve something that is added later. Ask its author to run `approve` again, which removes them.\n" % (extra, "" if extra == 1 else "s", "es" if extra == 1 else ""))
        return EXIT_FINDINGS
    if not args.yes:
        sys.stdout.write("This lock approves %d item%s here. Read them, then: agent-autorun-guard trust --yes\n" % (len(hits), "" if len(hits) == 1 else "s"))
        return EXIT_FINDINGS
    trust.add(text)
    sys.stdout.write("You now accept this lock: %d item%s. If the lock changes, you will be asked again.\n" % (len(hits), "" if len(hits) == 1 else "s"))
    return EXIT_OK
