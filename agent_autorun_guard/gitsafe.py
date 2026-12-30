"""Fetch a remote repository for scanning without running anything from it."""
from __future__ import annotations

import os
import re
import subprocess
import tempfile
from typing import Tuple

_URL_OK = re.compile(r"^https://[A-Za-z0-9.-]+(?::\d+)?/[\w./~%+-]+$")


class CloneError(Exception):
    pass


def clone(url: str, timeout: int = 180) -> Tuple[tempfile.TemporaryDirectory, str]:
    """Shallow-clone `url` into a temp folder. Returns (tempdir handle, path).

    git hooks, LFS smudge filters, submodules and non-https transports are all off,
    and credentials are never prompted for.
    """
    if not _URL_OK.match(url) or ".." in url:
        raise CloneError("only plain https:// repository URLs are accepted (got %r)" % url)
    tmp = tempfile.TemporaryDirectory(prefix="aag-clone-")
    dest = os.path.join(tmp.name, "repo")
    env = dict(os.environ)
    env.update({
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_LFS_SKIP_SMUDGE": "1",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_ASKPASS": "true",
        "GIT_ALLOW_PROTOCOL": "https",
    })
    cmd = [
        "git",
        "-c", "core.hooksPath=/dev/null",
        "-c", "core.fsmonitor=false",
        "-c", "protocol.file.allow=never",
        "-c", "protocol.ext.allow=never",
        "-c", "filter.lfs.smudge=",
        "-c", "filter.lfs.process=",
        "-c", "filter.lfs.required=false",
        "-c", "credential.helper=",
        "-c", "advice.detachedHead=false",
        "clone", "--quiet", "--depth", "1", "--single-branch", "--no-tags", "--no-recurse-submodules",
        "--", url, dest,
    ]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env, cwd=tmp.name)
    except (OSError, subprocess.SubprocessError) as exc:
        tmp.cleanup()
        raise CloneError("git clone failed: %s" % exc)
    if res.returncode != 0:
        tmp.cleanup()
        raise CloneError("git clone failed: %s" % res.stderr.strip()[:300])
    return tmp, dest
