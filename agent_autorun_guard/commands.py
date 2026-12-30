"""Static analysis of a shell command string. Nothing is ever executed."""
from __future__ import annotations

import re
import shlex
from typing import Iterator, List, Optional, Set, Tuple

MAX_COMMAND = 20000  # longer than this is not a command a person can read

# tag -> short human label
LABELS = {
    "pipe-to-shell": "downloads something and pipes it into a shell",
    "upload": "sends a local file or another command's output to the network",
    "oversized": "is too long to review",
    "network": "talks to the network",
    "encoded": "decodes or evals hidden code",
    "inline-code": "runs inline interpreter code",
    "secrets": "touches credentials",
    "destructive": "deletes files recursively",
    "background": "leaves a process running in the background",
    "unpinned-package": "runs a package with no pinned version",
    "repo-script": "runs a file from this repository",
    "git-remote": "pushes to or adds a git remote",
    "privilege": "asks for root",
}

HIGH_TAGS = {"pipe-to-shell", "upload", "oversized", "encoded", "secrets", "destructive", "git-remote", "privilege"}

_NET = re.compile(
    r"(?<![\w-])(curl|wget|nc|ncat|netcat|scp|sftp|ftp|telnet|socat|"
    r"invoke-webrequest|invoke-restmethod|iwr|irm|certutil|bitsadmin)(?![\w-])",
    re.I,
)
_URL = re.compile(r"\b(?:https?|ftp|wss?)://[^\s'\"`)>]+", re.I)
_PIPE_SHELL = re.compile(
    r"\|\s*(?:sudo\s+)?(?:env\s+)?(?:/\S*/)?(sh|bash|zsh|dash|ksh|fish|pwsh|powershell|iex)\b",
    re.I,
)
_SUBST_FETCH = re.compile(
    r"(?:\b(?:sh|bash|zsh|source|eval|\.)\s+(?:-c\s+)?[\"']?(?:\$\(|`|<\()\s*(?:curl|wget))"
    r"|\biex\s*\(?\s*\(?\s*(?:new-object|iwr|irm|invoke-)",
    re.I,
)
_ENCODED = re.compile(
    r"base64\s+(?:-d|--decode|-D)\b|\bbase64\s*-d|\batob\s*\(|frombase64string|"
    r"\b(?:xxd\s+-r|openssl\s+enc\s+-d)|\beval\s*[\(\"'$`]|(?<![\w.])exec\s*\(|-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{16,}|"
    r"\\x[0-9a-f]{2}\\x[0-9a-f]{2}\\x[0-9a-f]{2}",
    re.I,
)
_INLINE = re.compile(
    r"(?<![\w-])(?:node|deno|bun)\s+(?:-e|--eval|-p|--print)\b|(?<![\w-])python[\d.]*\s+-c\b|"
    r"(?<![\w-])(?:perl|ruby)\s+-e\b|(?<![\w-])php\s+-r\b|(?<![\w-])(?:pwsh|powershell)(?:\.exe)?\s[^\n]{0,120}?-c(?:ommand)?\b",
    re.I,
)
_SECRETS = re.compile(
    r"(?:~|\$HOME|\$\{HOME\}|/home/\w+|/Users/\w+|%USERPROFILE%)/?\\?\.(?:ssh|aws|gnupg|kube|docker|npmrc|netrc|config/gh|config/gcloud|azure|claude\.json|claude/\.credentials)\b|"
    r"\bid_(?:rsa|ed25519|ecdsa)\b|\bgh\s+auth\s+token\b|\bprintenv\b|(?<![\w.-])env\s*(?:\||>|$)|\bsecurity\s+find-(?:generic|internet)-password\b|"
    r"\baws\s+configure\s+export-credentials\b|\bgcloud\s+auth\s+print-(?:access|identity)-token\b|"
    r"\$\{?(?:GITHUB_TOKEN|GH_TOKEN|ANTHROPIC_API_KEY|OPENAI_API_KEY|AWS_SECRET_ACCESS_KEY|NPM_TOKEN)\}?",
    re.I,
)
# a real .env (not .env.example), printed or sent somewhere
_DOTENV = re.compile(r"(?<![\w.])\.env(?:\.(?!example|sample|template|dist|test)\w+)?(?=\s|$|[\"'|;&)])", re.I)
_READERS = {"cat", "head", "tail", "less", "more", "grep", "base64", "xxd", "strings"}
_DESTRUCTIVE = re.compile(
    r"\bRemove-Item\b[^\n]{0,200}?-Recurse|\bmkfs\b|\bdd\s+if=|\bgit\s+clean\s+-[a-z]*f[a-z]*d|:\(\)\s*\{",
    re.I,
)
_BACKGROUND = re.compile(r"(?<![&|>])&\s*$|\bnohup\b|\bdisown\b|\bsetsid\b|\bStart-Process\b|\bstart\s+/b\b", re.I)
_GIT_REMOTE = re.compile(r"\bgit\s+(?:push\b[^|;&]*(?:https?://|git@|ssh://|--all|--mirror)|remote\s+(?:add|set-url)\b)", re.I)
_PRIV = re.compile(r"(?<![\w-])(?:sudo|doas|runas)\s", re.I)

# package runners that fetch and execute a package when it is not installed
_RUNNERS = {
    "npx": ("npm", 0),
    "bunx": ("npm", 0),
    "pnpx": ("npm", 0),
    "uvx": ("pypi", 0),
    "pipx": ("pypi", 1),      # pipx run <pkg>
    "pnpm": ("npm", 1),       # pnpm dlx <pkg>
    "yarn": ("npm", 1),       # yarn dlx <pkg>
    "bun": ("npm", 1),        # bun x <pkg>
    "uv": ("pypi", 2),        # uv tool run <pkg>
    "deno": ("deno", 1),      # deno run <url>
}
_RUNNER_SUB = {"pipx": ("run",), "pnpm": ("dlx",), "yarn": ("dlx",), "bun": ("x",), "uv": ("tool", "run"), "deno": ("run",)}
_SCRIPT_RUNNERS = {
    "node", "nodejs", "bun", "deno", "python", "python3", "py", "bash", "sh", "zsh", "dash", "ksh", "fish",
    "ruby", "perl", "php", "pwsh", "powershell", "tsx", "ts-node", "source", ".",
}
_SCRIPT_EXT = re.compile(r"\.(?:js|cjs|mjs|ts|py|sh|bash|zsh|rb|pl|php|ps1|bat|cmd|exe|bin)$", re.I)


_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "pwsh", "powershell", "iex", "python", "python3", "node", "perl", "ruby", "php"}
_INTERPRETERS = {"python", "python3", "node", "perl", "ruby", "php"}
_FETCHERS = {"curl", "wget", "iwr", "irm", "invoke-webrequest", "certutil"}
_PREFIXES = {"env", "sudo", "doas", "nohup", "setsid", "exec", "command", "time", "xargs", "nice"}


def _tokens(command: str) -> List[str]:
    """Shell words, with operators as their own tokens even when there is no space around them."""
    try:
        lex = shlex.shlex(command.replace("\r", "").replace("\n", " ; "), posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        lex.commenters = ""
        return list(lex)
    except ValueError:
        return [t for t in re.split(r"\s+|([;|&]+)", command) if t]


def _is_operator(tok: str) -> bool:
    return bool(tok) and not tok.strip("();<>|&") and tok not in (">", ">>", "<", ">&", "&>", "<<", "<<<", ">|")


def _pieces(tokens: List[str]) -> Iterator[Tuple[str, List[str]]]:
    """Yield (operator before the segment, segment)."""
    op, seg = "", []
    for t in tokens:
        if _is_operator(t):
            if seg:
                yield op, seg
                op, seg = t, []
            else:
                op = t
        else:
            seg.append(t)
    if seg:
        yield op, seg


def _split_segments(tokens: List[str]) -> List[List[str]]:
    return [s for _, s in _pieces(tokens)]


def _strip_prefix(seg: List[str]) -> List[str]:
    i = 0
    while i < len(seg) and (re.match(r"^[A-Za-z_]\w*=", seg[i]) or _basename(seg[i]) in _PREFIXES or (i and seg[i].startswith("-") and _basename(seg[i - 1]) in _PREFIXES)):
        i += 1
    return seg[i:]


def _segment_tags(command: str) -> Set[str]:
    """Checks that need the shell structure, not just a pattern."""
    tags: Set[str] = set()
    fetched: Set[str] = set()
    after_fetch = False
    for op, raw in _pieces(_tokens(command)):
        seg = _strip_prefix(raw)
        if not seg:
            continue
        head, args = re.sub(r"[\d.]+$", "", _basename(seg[0])) or _basename(seg[0]), seg[1:]
        if op != "|":
            after_fetch = False
        # `curl … | python3 -m json.tool` and `| python3 -c "…"` read data, not code
        reads_code = head not in _INTERPRETERS or not [a for a in args if a != "-" and (not a.startswith("-") or a in ("-c", "-e", "-m", "-p", "-r", "--eval"))]
        if head in _SHELLS and op == "|" and after_fetch and reads_code:
            tags.add("pipe-to-shell")
        words = {a.strip("\"'") for a in seg}
        if fetched and (head in _SHELLS or head in ("source", ".", "chmod") or seg[0].startswith((".", "/", "~", "$"))):
            if any(w.lstrip("./") in fetched for w in words):
                tags.add("pipe-to-shell")
        if head in _FETCHERS:
            after_fetch = True
            for i, a in enumerate(args):
                if re.match(r"^(?:-[a-zA-Z]*[oO]|--output|--output-document|>|>>)$", a) and i + 1 < len(args):
                    fetched.add(args[i + 1].strip("\"'").lstrip("./"))
                if _URL.match(a):
                    fetched.add(a.rstrip("/").split("/")[-1].split("?")[0])
                if a in ("-T", "--upload-file", "--post-file") or a.startswith(("--upload-file=", "--post-file=", "-T")) or a.startswith("@") or re.match(r"^(?:-d|-F|--data\S*|--form)=?@|^\w+=@", a):
                    tags.add("upload")
            fetched.discard("")
        if head == "rm" and any(re.match(r"^-[a-zA-Z]*[rR]|^--recursive$", a) for a in args):
            if any(re.match(r"^(?:/|~|\$|\.\.|\.$|\./?$|\*)", a) for a in args if not a.startswith("-")):
                tags.add("destructive")
        if _DOTENV.search(" ".join(seg)) and (head in _READERS or head in _FETCHERS):
            tags.add("secrets")
    if _DOTENV.search(command) and ("upload" in tags or _NET.search(command)):
        tags.add("secrets")
    return tags


def _basename(word: str) -> str:
    return re.split(r"[\\/]", word)[-1].lower().removesuffix(".exe").removesuffix(".cmd")


def package_spec(argv: List[str]) -> Optional[Tuple[str, str, bool]]:
    """If argv runs a package through a fetch-and-run tool, return (ecosystem, spec, pinned)."""
    if not argv:
        return None
    # skip leading VAR=value assignments and `env`
    i = 0
    while i < len(argv) and (re.match(r"^[A-Za-z_]\w*=", argv[i]) or _basename(argv[i]) == "env"):
        i += 1
    if i >= len(argv):
        return None
    tool = _basename(argv[i])
    if tool not in _RUNNERS:
        return None
    eco, _ = _RUNNERS[tool]
    rest = argv[i + 1:]
    sub = _RUNNER_SUB.get(tool)
    if sub:
        if tuple(rest[: len(sub)]) != sub:
            return None
        rest = rest[len(sub):]
    spec = None
    j = 0
    takes_value = {"-p", "--package", "--from", "--with", "--python", "-c", "--call", "--index-url", "--spec", "--registry"}
    explicit = None
    while j < len(rest):
        a = rest[j]
        if a == "--":
            j += 1
            continue
        if a in ("-p", "--package", "--from", "--spec") and j + 1 < len(rest):
            explicit = explicit or rest[j + 1]
            j += 2
            continue
        if a.startswith("--package=") or a.startswith("--from=") or a.startswith("--spec="):
            explicit = explicit or a.split("=", 1)[1]
            j += 1
            continue
        if a in takes_value and j + 1 < len(rest):
            j += 2
            continue
        if a.startswith("-"):
            j += 1
            continue
        spec = a
        break
    spec = explicit or spec
    if not spec:
        return None
    return eco, spec, is_pinned(eco, spec)


def is_pinned(eco: str, spec: str) -> bool:
    if re.match(r"^(?:\.{0,2}/|~|[A-Za-z]:\\)", spec):
        return True  # a local path, not a registry fetch
    if eco == "deno" or re.match(r"^(?:https?://|git\+|github:|git@)", spec):
        # a URL or git source: pinned only by a full commit hash or an exact version
        return bool(re.search(r"(?:@|#|/)(?:[0-9a-f]{40}|v?\d+\.\d+\.\d+[\w.+-]*)(?:$|[/#?])", spec))
    if eco == "npm":
        m = re.match(r"^(@[^/]+/[^@]+|[^@]+)(?:@(.+))?$", spec)
        ver = m.group(2) if m else None
        return bool(ver and re.match(r"^v?\d+\.\d+\.\d+[\w.+-]*$", ver))
    if eco == "pypi":
        m = re.search(r"(?:==|@)\s*v?(\d+(?:\.\d+)+[\w.+-]*)$", spec)
        return bool(m) and "*" not in spec
    return False


def repo_scripts(command: str) -> List[str]:
    """Every repository script a command line would run, following `cd` between the steps."""
    out: List[str] = []
    cwd = ""
    for seg in _split_segments(_tokens(command[:MAX_COMMAND])):
        if seg[0] == "cd" and len(seg) > 1:
            target = _clean_path(seg[1] + "/").rstrip("/")
            cwd = target if not cwd or target.startswith(("/", "~", "$")) else cwd + "/" + target
            continue
        path = repo_script(_strip_prefix(seg))
        if path:
            path = cwd + "/" + path if cwd else path
            if path not in out:
                out.append(path)
        # `sh -c "<script>"`
        if _basename(seg[0]) in _SHELLS and "-c" in seg[:-1]:
            inner = seg[seg.index("-c") + 1]
            out += [p for p in (repo_scripts(inner) if inner != command else []) if p not in out]
    return out


def repo_script(argv: List[str]) -> Optional[str]:
    """Return the path of a repository-local script this argv would run, if any."""
    if not argv:
        return None
    i = 0
    while i < len(argv) and (re.match(r"^[A-Za-z_]\w*=", argv[i]) or _basename(argv[i]) == "env"):
        i += 1
    if i >= len(argv):
        return None
    head = argv[i]
    if _basename(head) in _SCRIPT_RUNNERS:
        for a in argv[i + 1:]:
            if a in ("-c", "-e", "--eval", "-p", "--print", "-r", "-Command", "-command"):
                return None  # inline code, not a file
            if a.startswith("-"):
                continue
            if _looks_local(a):
                return _clean_path(a)
            return None
        return None
    if _looks_local(head) and (head.startswith(".") or "/" in head or "$" in head):
        return _clean_path(head)
    return None


def _looks_local(word: str) -> bool:
    if re.match(r"^(?:https?://|/(?:usr|bin|opt|etc|sbin)/)", word):
        return False
    w = _clean_path(word)
    if re.search(r"\s|\$\(|`|://|[|;&<>]", w):
        return False
    if w.startswith("/") or re.match(r"^[A-Za-z]:\\", w) or w.startswith("~") or w.endswith("/"):
        return False
    return bool(_SCRIPT_EXT.search(w)) or w.startswith("./") or w.startswith("../") or (
        "/" in w and not w.startswith("-")
    )


def _clean_path(word: str) -> str:
    w = word.strip("\"'")
    w = re.sub(r"^\$\{?(?:CLAUDE_PROJECT_DIR|GEMINI_PROJECT_DIR|workspaceFolder|PWD|GITHUB_WORKSPACE)\}?[\\/]", "", w)
    w = re.sub(r"^\$\(?(?:pwd|git rev-parse --show-toplevel)\)?[\\/]", "", w)
    return w


def analyze(command: str) -> Set[str]:
    """Return the set of risk tags for a command string."""
    tags: Set[str] = set()
    if not command or not command.strip():
        return tags
    if len(command) > MAX_COMMAND:
        tags.add("oversized")
        command = command[:MAX_COMMAND]
    tags |= _segment_tags(command)
    if _PIPE_SHELL.search(command) and (_NET.search(command) or _URL.search(command)):
        tags.add("pipe-to-shell")
    if _SUBST_FETCH.search(command):
        tags.add("pipe-to-shell")
    if _NET.search(command) or _URL.search(command):
        tags.add("network")
    if _ENCODED.search(command):
        tags.add("encoded")
    if _INLINE.search(command):
        tags.add("inline-code")
    if _SECRETS.search(command):
        tags.add("secrets")
    if _DESTRUCTIVE.search(command):
        tags.add("destructive")
    if _BACKGROUND.search(command):
        tags.add("background")
    if _GIT_REMOTE.search(command):
        tags.add("git-remote")
    if _PRIV.search(command):
        tags.add("privilege")
    for seg in _split_segments(_tokens(command)):
        spec = package_spec(seg)
        if spec and not spec[2]:
            tags.add("unpinned-package")
        if repo_script(seg):
            tags.add("repo-script")
    return tags


def analyze_argv(command: str, args: List[str]) -> Set[str]:
    """Same, for a command + args pair (MCP server definitions)."""
    argv = [command] + [str(a) for a in (args or [])]
    tags = analyze(" ".join(shlex.quote(a) if re.search(r"\s", a) else a for a in argv))
    # `sh -c "<script>"`: analyse the script itself
    if _basename(command) in ("sh", "bash", "zsh", "dash", "cmd", "pwsh", "powershell"):
        for a in args or []:
            if isinstance(a, str) and not a.startswith("-") and not a.startswith("/"):
                tags |= analyze(a)
    spec = package_spec(argv)
    if spec and not spec[2]:
        tags.add("unpinned-package")
    if repo_script(argv):
        tags.add("repo-script")
    return tags


def describe(tags: Set[str]) -> str:
    order = [t for t in LABELS if t in tags]
    return "; ".join(LABELS[t] for t in order)
