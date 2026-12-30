#!/usr/bin/env python3
"""Entry point for the Claude Code plugin hooks. Needs python3 3.9+ and nothing else."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from agent_autorun_guard import hook
except Exception:  # noqa: BLE001 - never break a session
    sys.exit(0)

if __name__ == "__main__":
    sys.exit(hook.run(sys.argv[1] if len(sys.argv) > 1 and sys.argv[1] in ("pre", "session") else "pre"))
