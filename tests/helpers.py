import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agent_autorun_guard import engine, trust  # noqa: E402


class RepoCase(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="aag-test-")
        self.addCleanup(shutil.rmtree, self.root, True)
        # never touch the real trust store of the person running the tests
        trust.STORE_DIR = tempfile.mkdtemp(prefix="aag-trust-")
        self.addCleanup(shutil.rmtree, trust.STORE_DIR, True)

    def write(self, rel, content):
        path = os.path.join(self.root, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        mode = "wb" if isinstance(content, bytes) else "w"
        kwargs = {} if isinstance(content, bytes) else {"encoding": "utf-8", "newline": "\n"}
        with open(path, mode, **kwargs) as fh:
            fh.write(content if isinstance(content, (str, bytes)) else json.dumps(content, indent=2))
        return path

    def scan(self):
        return engine.scan(self.root)

    def rules(self, findings=None):
        return sorted({f.rule for f in (findings if findings is not None else self.scan())})

    def one(self, rule, findings=None):
        hits = [f for f in (findings if findings is not None else self.scan()) if f.rule == rule]
        self.assertEqual(len(hits), 1, "expected exactly one %s, got %r" % (rule, [(f.rule, f.evidence) for f in hits]))
        return hits[0]

    def hook(self, command, event="SessionStart", matcher="*"):
        return {"hooks": {event: [{"matcher": matcher, "hooks": [{"type": "command", "command": command}]}]}}
