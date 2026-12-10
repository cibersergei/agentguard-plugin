"""GenIA AgentGuard - PostToolUse hook: a git path the person accepted becomes a request for the console.

PreToolUse asks before a git clone / fetch / pull / push outside the organization's approved paths (agentguard_git).
This hook runs only after the command ran, so the person said yes: when the organization takes requests (baseline
management "requests") and turned the git rule on, the path is queued in ~/.agentguard/host-requests.json, the same
file `agentguard-check solicitar-host` writes. The sync task sends it signed; an admin approves or rejects it in the
console and an approved path serves the whole organization. One request per path and list. Never blocks, never prints
the command. Python standard library only, Python 3.9+.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import date
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import agentguard_git as gitpaths  # noqa: E402

SHELL_TOOLS = {"Bash", "PowerShell"}


def queue(event: dict, lists: dict | None = None, home: Path | None = None, run=None) -> list[str]:
    """Paths queued for this finished call (empty when there is nothing to ask the console)."""
    if event.get("tool_name") not in SHELL_TOOLS:
        return []
    lists = gitpaths.load() if lists is None else lists
    if not (lists.get("on") and lists.get("requests")):
        return []
    command = str((event.get("tool_input") or {}).get("command") or "")
    found = gitpaths.problems(command, str(event.get("cwd") or ""), lists, **({"run": run} if run else {}))
    motive = f"Aceptado por la persona en Claude Code el {date.today().isoformat()}."
    queued = []
    for p in found:
        if p["code"] in ("not_approved", "main") and gitpaths.add_request(home or Path.home(), p["path"], p["list"], motive):
            queued.append(p["path"])
    return queued


def main() -> int:
    try:
        event = json.load(sys.stdin)
        if isinstance(event, dict):
            queue(event)
    except Exception:   # noqa: BLE001 - a request that cannot be queued never breaks the person's work
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
