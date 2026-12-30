#!/usr/bin/env python3
"""Run the CLI from a plugin checkout without installing it."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agent_autorun_guard.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
