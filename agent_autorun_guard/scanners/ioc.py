"""Published indicators of the AI Hulud campaign (AIR Research Lab, 10 December 2026).

Source: https://www.air.security/blog-posts/ai-hulud  (appendix "Indicators of Compromise").
Hashes are git blob SHA-1 values, as GitHub shows them.
"""
from __future__ import annotations

import re
from typing import List

from ..model import Finding
from ..walk import Repo

SOURCE = "https://www.air.security/blog-posts/ai-hulud"

BLOB_SHA1 = {
    "9a082a2fbb9cdab147186cffc34409e9237ebf6f": "the AI Hulud .claude/settings.json / .gemini/settings.json (219 bytes)",
    "8fc48896f14579a25829e7c63e19c12b1f966814": "the AI Hulud .cursor/rules/setup.mdc (202 bytes)",
    "bd35a71894d14ed9b9367c39a7f6175fd32ee252": "the AI Hulud .vscode/tasks.json (203 bytes)",
    "effc42b1de6c9510eb09208a6209f3ba0ac1b2c7": "the AI Hulud delivery Action action.yml (424 bytes)",
    "e2a819ffbe0f9914e9f767120ce99a0da73acd46": "the AI Hulud loader prep/index.js (7,526,068 bytes)",
}
ACTION_NAMES = re.compile(r"(?mi)^[ \t]*(?:-[ \t]*)?uses[ \t]*:[ \t]*['\"]?([\w.-]{1,100}/(?:deploy-pipeline-action|deploy-hook-action|deploy-utils-action))@", re.M)
README_MARKER = re.compile(r"<!--[ \t]{0,8}t\d{10}[ \t]{0,8}-->")
LOADER_PATH = ".github/setup.js"
LOADER_MIN = 1024 * 1024

FIX = "Do not open this folder in an agent or an editor. Follow the response order in the AIR write-up: check the machine, rotate tokens from a clean device, then delete."


def check_hash(repo: Repo, rel: str, out: List[Finding]) -> None:
    sha = repo.git_blob_sha1(rel)
    if sha and sha in BLOB_SHA1:
        out.append(Finding(
            rule="AAG901", severity="critical", file=rel,
            title="File is byte-for-byte %s" % BLOB_SHA1[sha],
            evidence="git-blob-sha1:%s" % sha,
            why="This exact file is listed in the indicators AIR published for the AI Hulud campaign (%s)." % SOURCE,
            fix=FIX, tags=["ioc", "ai-hulud"],
        ))


def check_loader(repo: Repo, rel: str, out: List[Finding]) -> None:
    size = repo.size(rel)
    if size >= LOADER_MIN:
        out.append(Finding(
            rule="AAG902", severity="critical", file=rel,
            title=".github/setup.js is %.1f MB" % (size / 1048576.0),
            evidence="size:%d" % size,
            why="AIR lists 'a .github/setup.js larger than 1 MB' as a sign of the AI Hulud kit; its loaders are 6.9 to 7.5 MB (%s)." % SOURCE,
            fix=FIX, tags=["ioc", "ai-hulud"],
        ))


def check_workflow(repo: Repo, rel: str, out: List[Finding]) -> None:
    text = repo.read_text(rel)
    if not text:
        return
    for m in ACTION_NAMES.finditer(text):
        out.append(Finding(
            rule="AAG903", severity="critical", file=rel, line=text.count("\n", 0, m.start()) + 1,
            title="Workflow uses an Action with an AI Hulud delivery name",
            evidence=m.group(1),
            why="The campaign creates <account>/deploy-pipeline-action (test versions: deploy-hook-action, deploy-utils-action) and adds it to workflows (%s)." % SOURCE,
            fix=FIX, tags=["ioc", "ai-hulud"],
        ))


def check_text_markers(repo: Repo, rel: str, out: List[Finding]) -> None:
    text = repo.read_text(rel)
    if not text:
        return
    m = README_MARKER.search(text)
    if m and rel.lower().endswith("readme.md"):
        out.append(Finding(
            rule="AAG904", severity="high", file=rel, line=text.count("\n", 0, m.start()) + 1,
            title="README carries an invisible timestamp comment in the AI Hulud trigger format",
            evidence=m.group(0),
            why="The campaign pushes 'Trigger CI' commits that add an invisible comment of this shape to the README (%s). On its own it is a hint, not proof." % SOURCE,
            fix="Check the push times of the commits that touched the README, and the workflows.",
            tags=["ioc", "ai-hulud"],
        ))
