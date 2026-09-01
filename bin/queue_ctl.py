#!/usr/bin/env python3
"""Investigation queue control (used by run_investigations.sh and the agent).

Usage:
  queue_ctl.py claim            -> prints one pending item as JSON (or {})
  queue_ctl.py finish <qid> done|failed|pending|skipped
  queue_ctl.py stats
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from soc import state  # noqa: E402


def main() -> None:
    cmd = sys.argv[1] if len(sys.argv) > 1 else "stats"
    if cmd == "claim":
        item = state.claim_next()
        print(json.dumps(item or {}))
    elif cmd == "finish":
        state.finish(sys.argv[2], sys.argv[3])
        print(json.dumps({"ok": True}))
    else:
        print(json.dumps({"pending": state.pending_count()}))


if __name__ == "__main__":
    main()
