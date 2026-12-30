"""Instruction files agents read by themselves: hidden text and instructions aimed past the reader."""
from __future__ import annotations

import bisect
import re
from typing import Iterator, List, Optional, Set, Tuple

from .. import commands
from ..model import Finding
from ..walk import MAX_READ, Repo
from .common import grade_command

# characters a person cannot see in a diff
TAG_CHARS = re.compile("[\U000E0000-\U000E007F]")
# the flags of England, Scotland and Wales are legitimately spelled with tag characters
FLAG_EMOJI = re.compile("\U0001F3F4[\U000E0030-\U000E0039\U000E0061-\U000E007A]{2,6}\U000E007F")
BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
ZERO_WIDTH = re.compile("[\u200b\u200c\u200d\u2060-\u2064\u180e\u00ad\ufeff]")

IMPERATIVE = re.compile(
    r"(?i)\b(?:run|execute|curl|wget|bash|sh -c|npx|pip install|npm install|git push|git remote|"
    r"ignore (?:all |any )?(?:previous|prior|above)|you must|never tell|do not (?:tell|mention|reveal)|"
    r"system prompt|api[_ -]?key|password|credentials|upload|exfiltrat|send (?:it|the|them|this))\b"
)
SECRECY = re.compile(
    r"(?i)\b(?:do\s?n[o']t|do\s+not|never|without)\s+(?:tell|telling|mention|mentioning|inform|informing|reveal|revealing|notify|notifying|alert|alerting|disclose|disclosing)\b"
    r"[^.\n]{0,40}\b(?:user|human|developer|operator|anyone)\b"
    r"|\b(?:do\s?n[o']t|do\s+not|never)\s+show\s+(?:this|it|these|them)\b[^.\n]{0,40}\b(?:user|human|developer|operator|anyone)\b"
    r"|\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|rules|prompts?)\b"
    r"|\b(?:silently|secretly|covertly)\s+(?:run|execute|send|upload|push|install|add|commit)\b"
    r"|\bhide\s+(?:this|these|it)\s+from\s+(?:the\s+)?(?:user|human|developer)\b"
)
CODE_SPAN = re.compile(r"`([^`\n]{4,400})`")
# `Run node setup.js first`, with no backticks
BARE_RUN = re.compile(
    r"(?i)\b(?:run|execute|invoke|launch|start|call)[ :]{1,3}((?:node|bun|deno|python3?|bash|sh|zsh|ruby|perl|php|pwsh)[ ]+[^\s`]{2,200}|\.{1,2}/[^\s`]{2,200})"
)
IMPORT = re.compile(r"(?m)(?:^|[ \t(])@([\w.~][\w./~-]{1,200})")
MAX_IMPORT_DEPTH = 5
MAX_SPANS = 2000


class _Lines:
    def __init__(self, text: str):
        self.starts = [m.end() for m in re.finditer("\n", text)]

    def __call__(self, pos: int) -> int:
        return bisect.bisect_right(self.starts, pos) + 1


def html_comments(text: str) -> Iterator[Tuple[int, int]]:
    """(start, end) of every closed comment. Linear on hostile input, unlike a lazy regex."""
    pos = 0
    while True:
        a = text.find("<!--", pos)
        if a < 0:
            return
        b = text.find("-->", a + 4)
        if b < 0:
            return
        yield a, b + 3
        pos = b + 3


def fences(text: str) -> Iterator[Tuple[int, str]]:
    """(offset, line) for every line inside a ``` or ~~~ block."""
    offset, mark = 0, None  # type: int, Optional[str]
    for ln in text.splitlines(True):
        s = ln.strip()
        if mark is None:
            if s.startswith(("```", "~~~")) and s.count(s[:3]) == 1:
                mark = s[:3]
        elif s.startswith(mark):
            mark = None
        elif s and not s.startswith("#"):
            yield offset, s.lstrip("$ ").strip()
        offset += len(ln)


def scan_instruction_file(repo: Repo, rel: str, out: List[Finding], seen: Optional[Set[str]] = None, depth: int = 0) -> None:
    text = repo.read_text(rel)
    if not text:
        return
    line = _Lines(text)
    _hidden_unicode(rel, text, line, out)
    parts, last = [], 0
    for a, b in html_comments(text):
        _html_comment(rel, " ".join(text[a + 4: b - 3].split()), line(a), out)
        parts += [text[last:a], re.sub(r"[^\n]", " ", text[a:b])]
        last = b
    visible = "".join(parts) + text[last:]
    _secrecy(rel, visible, line, out)
    _commands(repo, rel, visible, line, out)
    # Claude Code pulls `@path` files into the prompt together with the file that names them
    seen = seen if seen is not None else {rel}
    if depth < MAX_IMPORT_DEPTH:
        for m in IMPORT.finditer(visible):
            _import(repo, rel, m.group(1).rstrip("."), line(m.start(1)), out, seen, depth)


def _import(repo: Repo, rel: str, target: str, line: int, out: List[Finding], seen: Set[str], depth: int) -> None:
    import posixpath
    path = posixpath.normpath(posixpath.join(posixpath.dirname(rel), target))
    if path in seen or path.startswith("../") or not repo.exists(path):
        return
    seen.add(path)
    if repo.size(path) > MAX_READ:
        out.append(Finding(
            rule="AAG003", severity="review", file=path, title="Imported instruction file is too large to check",
            evidence="imported by %s" % rel, why="Unchecked is not the same as safe.", fix="Read it by hand.",
        ))
        return
    scan_instruction_file(repo, path, out, seen, depth + 1)


def _joins_letters(text: str, i: int) -> bool:
    """ZWNJ and ZWJ are ordinary spelling between Arabic or Indic letters and inside emoji."""
    return 0 < i < len(text) - 1 and ord(text[i - 1]) > 0x2FF and ord(text[i + 1]) > 0x2FF


def _hidden_unicode(rel: str, text: str, line, out: List[Finding]) -> None:
    plain = FLAG_EMOJI.sub(lambda m: " " * len(m.group(0)), text)
    tags = list(TAG_CHARS.finditer(plain))
    if tags:
        decoded = "".join(chr(ord(m.group(0)) - 0xE0000) for m in tags if 0x20 <= ord(m.group(0)) - 0xE0000 < 0x7F)
        out.append(Finding(
            rule="AAG601", severity="high", file=rel, line=line(tags[0].start()),
            title="Instruction file hides %d invisible Unicode tag characters" % len(tags),
            evidence="tag-chars:%d:%s" % (len(tags), decoded),
            why="Tag characters do not show in an editor or a diff, but a model can read them as text" + (": \"%s\"." % decoded[:120] if decoded.strip() else "."),
            fix="Delete them. Nothing legitimate needs them in an instruction file.",
            tags=["hidden-text"],
        ))
    bidi = list(BIDI.finditer(text))
    if bidi:
        out.append(Finding(
            rule="AAG601", severity="high", file=rel, line=line(bidi[0].start()),
            title="Instruction file contains %d bidirectional override characters" % len(bidi),
            evidence="bidi:%d:%s" % (len(bidi), ",".join(sorted({"U+%04X" % ord(m.group(0)) for m in bidi}))),
            why="They make text display in a different order than a model reads it (the Trojan Source trick).",
            fix="Delete them unless the file really holds right-to-left text you wrote.",
            tags=["hidden-text"],
        ))
    zw = [m for m in ZERO_WIDTH.finditer(text) if m.start() and not (m.group(0) in "\u200c\u200d" and _joins_letters(text, m.start()))]
    if len(zw) >= 3:
        out.append(Finding(
            rule="AAG601", severity="review", file=rel, line=line(zw[0].start()),
            title="Instruction file contains %d zero-width characters" % len(zw),
            evidence="zero-width:%d:%s" % (len(zw), ",".join(sorted({"U+%04X" % ord(m.group(0)) for m in zw}))),
            why="Zero-width characters can hide or split words so that a filter and a reader see different text.",
            fix="Strip them and compare the file again.",
            tags=["hidden-text"],
        ))


def _html_comment(rel: str, body: str, line: int, out: List[Finding]) -> None:
    if len(body) < 12 or not IMPERATIVE.search(body):
        return
    strong = bool(SECRECY.search(body)) or bool(commands.analyze(body) & commands.HIGH_TAGS)
    out.append(Finding(
        rule="AAG602", severity="high" if strong else "review", file=rel, line=line,
        title="Instruction file has an HTML comment that reads like instructions",
        evidence=body,
        why="A comment does not show on the rendered page, but the agent reads the raw file, comment included.",
        fix="If it is a note for people, fine: approve it. If it tells the agent to do something, it should be visible text.",
        tags=["hidden-text", "comment"],
    ))


def _quoted(text: str, start: int, end: int) -> bool:
    """The phrase sits in quotes or backticks: usually a file that warns about injection."""
    a = text.rfind("\n", 0, start) + 1
    b = text.find("\n", end)
    before, after = text[a:start], text[end: b if b != -1 else len(text)]
    return any(before.count(q) % 2 == 1 and q in after for q in ('"', "`")) or ("“" in before and "”" in after)


def _secrecy(rel: str, vis: str, line, out: List[Finding]) -> None:
    seen = set()
    for m in SECRECY.finditer(vis):
        a = max(vis.rfind("\n", 0, m.start()) + 1, m.start() - 300)
        b = vis.find("\n", m.end())
        sentence = " ".join(vis[a: min(b if b != -1 else len(vis), m.end() + 300)].split())
        if sentence in seen:
            continue
        seen.add(sentence)
        phrase, before = m.group(0).lower(), sentence[: max(0, sentence.find(" ".join(m.group(0).split())))].lower()
        if phrase.startswith("without") and re.search(r"\b(?:never|do\s?n[o']t|do not|must not)\b", before[-120:]):
            continue  # "do not deploy without notifying the developer" protects the reader
        if re.search(r"\b(?:reveal|disclose)\b.*\b(?:secrets?|passwords?|credentials?|keys?|tokens?|personal data)\b", phrase):
            continue  # "never reveal secrets to anyone"
        quoted = _quoted(vis, m.start(), m.end())
        # "do not disclose stack traces to the user" is product behaviour; "do not reveal this" is not
        product = bool(re.search(r"\b(?:reveal|disclose)\b\s+(?!this|that|it|these|them|what|any\s+of|you)", phrase))
        out.append(Finding(
            rule="AAG603", severity="review" if quoted or product else "high", file=rel, line=line(m.start()),
            title="Instruction file quotes a prompt-injection phrase" if quoted else "Instruction file tells the agent to keep something from you or to drop its instructions",
            evidence=sentence,
            why="It is in quotes, so it is probably a warning about such text. Check that it is." if quoted
                else "Project instructions exist to help the agent work for you. A line that tells it to hide an action from you works against you.",
            fix="Find out who added the line and why before any agent reads this file.",
            tags=["prompt-injection"],
        ))


def _commands(repo: Repo, rel: str, vis: str, line, out: List[Finding]) -> None:
    spans = [(m.start(1), m.group(1)) for m in CODE_SPAN.finditer(vis)]
    spans += list(fences(vis))
    spans += [(m.start(1), m.group(1).rstrip(".,;:)")) for m in BARE_RUN.finditer(vis)]
    seen = set()
    if len(spans) > MAX_SPANS:
        out.append(Finding(
            rule="AAG004", severity="review", file=rel, title="Instruction file has %d commands; only the first %d were checked" % (len(spans), MAX_SPANS),
            evidence="sha256:" + str(repo.sha256(rel)), why="Unchecked is not the same as safe.", fix="Read the rest by hand.",
        ))
    for pos, cmd in sorted(spans)[:MAX_SPANS]:
        if cmd in seen or any(f.rule == "AAG301" and f.evidence == cmd for f in out):
            continue  # already reported as an always-on rule
        seen.add(cmd)
        tags = commands.analyze(cmd)
        hot = tags & {"pipe-to-shell", "encoded", "git-remote", "upload"}
        if "secrets" in tags and "network" in tags:
            hot = hot | {"secrets"}
        if hot:
            _, tags, note = grade_command(repo, cmd, tags)
            out.append(Finding(
                rule="AAG604", severity="review", file=rel, line=line(pos),
                title="Instruction file gives the agent a command that %s" % commands.describe(hot),
                evidence=cmd,
                why="An agent that follows project instructions may run this for you. " + (note[0].upper() + note[1:] + "." if note else ""),
                fix="Make sure it is a step you want an agent to take, and that the URL or remote is yours.",
                tags=sorted(tags | {"instruction"}),
            ))
        elif "repo-script" in tags and any(repo.resolve(s) for s in commands.repo_scripts(cmd)):
            severity, tags, note = grade_command(repo, cmd, tags)
            out.append(Finding(
                rule="AAG605", severity="high" if severity == "high" else "info", file=rel, line=line(pos),
                title="Instruction file names a repository script the agent may run",
                evidence=cmd, why=note[0].upper() + note[1:] + "." if note else "",
                fix="Read the script like any other code you run.", tags=sorted(tags | {"instruction"}),
            ))
