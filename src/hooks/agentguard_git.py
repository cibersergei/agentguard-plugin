"""GenIA AgentGuard - git paths approved by the organization (download / upload). Python standard library only, 3.9+.

The organization approves PATHS, not only hosts, in baseline.json (egress, written by the verifier as SYSTEM/root):
  git_read   download: clone, fetch, pull, ls-remote, remote update
  git_write  upload: push (includes download)
  git_main   upload to main / master too (each entry must also be in git_write)
  git_control "on" turns the rule on in Claude Code and Cowork (default off: no change for a client that did not set it
              up). goose always applies it (agentguard_goose sets front "goose").
A path is "host" (every repository there), "host/owner/*" (every repository of that owner) or "host/owner/repo".
The real destination is read from git itself (git remote get-url [--push], which applies insteadOf rewrites), never from
the remote's name. Even on an approved path these always need the person: --force (and +refspec), push to main / master
without git_main, --mirror / --all, and configuration given on the command line (-c, --upload-pack, --receive-pack).
Claude Code and Cowork ask; goose cannot ask, so it blocks (agentguard_goose). When the person accepts in Claude Code,
agentguard_posttooluse queues a request for the console (add_request), as `agentguard-check solicitar-host` does.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

import agentguard_allowlist as allowlist

PATTERN = re.compile(r"^(\*\.)?[a-z0-9][a-z0-9.-]{0,252}(?:/[a-z0-9._~-]+)*(?:/\*)?$")
URL = re.compile(r"^(?:https?|ssh|git|git\+ssh|ssh\+git)://(?:[^@/]+@)?(\[[^\]]+\]|[^/:]+)(?::\d+)?/(.*)$", re.IGNORECASE)
SCP_LIKE = re.compile(r"^(?:[^@/\s]+@)?([a-z0-9][a-z0-9.-]+):(?!//)(.+)$", re.IGNORECASE)
GLOBAL_VALUE = {"-C", "--git-dir", "--work-tree", "--namespace"}
GLOBAL_CONFIG = {"-c", "--config-env", "--exec-path"}
READ = {"clone", "fetch", "pull", "ls-remote"}
VALUE_OPTS = {"-b", "--branch", "-o", "--origin", "--depth", "--reference", "--template", "--separate-git-dir", "-j",
              "--jobs", "--filter", "--shallow-since", "--shallow-exclude", "--server-option", "--push-option",
              "--refmap", "--negotiation-tip", "--recurse-submodules-default", "--signed", "--repo"}
CONFIG_OPTS = {"-c", "--config", "-u", "--upload-pack", "--receive-pack", "--exec"}
FORCE_OPTS = {"-f", "--force", "--force-with-lease", "--force-if-includes"}
MAIN_BRANCHES = {"main", "master"}
REQUEST_FILE = Path(".agentguard") / "host-requests.json"
LISTS = {"read": "git_read", "write": "git_write", "main": "git_main"}
LABEL = {"git_read": "bajar", "git_write": "subir", "git_main": "subir a main"}


def valid_pattern(value: str) -> bool:
    return len(value) <= 300 and bool(PATTERN.match(value)) and "/../" not in value + "/" and not value.endswith("/")


def _paths(values) -> list[str]:
    return [str(v).strip().lower() for v in (values if isinstance(values, list) else []) if valid_pattern(str(v).strip().lower())]


def load(path: Path | None = None) -> dict:
    """{"read", "write", "main", "requests"} from baseline.json. Missing or malformed: nothing approved."""
    try:
        egress = json.loads((path or allowlist.baseline_path()).read_text(encoding="utf-8"))["data"]["egress"]
    except (OSError, ValueError, KeyError, TypeError):
        egress = {}
    egress = egress if isinstance(egress, dict) else {}
    return {"read": _paths(egress.get("git_read")), "write": _paths(egress.get("git_write")),
            "main": _paths(egress.get("git_main")), "requests": egress.get("management") == "requests",
            "on": egress.get("git_control") == "on"}


def repo_path(url: str) -> str | None:
    """'host/owner/repo' of a remote URL; '' for a local path (no network); None when it cannot be read."""
    url = url.strip()
    if not url or re.search(r"[$`%]", url):
        return None
    if url.lower().startswith("file://") or re.match(r"^(?:[a-z]:[\\/]|[.~/\\])", url, re.IGNORECASE):
        return ""
    m = URL.match(url) or SCP_LIKE.match(url)
    if not m:
        return "" if "://" not in url and ":" not in url else None
    host, rest = m.group(1).strip("[]").lower(), m.group(2)
    parts = [p for p in re.split(r"[\\/]+", rest.lower()) if p]
    if not parts or any(p in (".", "..") for p in parts):
        return None
    parts[-1] = parts[-1][:-4] if parts[-1].endswith(".git") else parts[-1]
    return "/".join([host] + parts)


def matches(path: str, pattern: str) -> bool:
    host, _, rest = path.partition("/")
    phost, _, prest = pattern.partition("/")
    if not allowlist.approved(host, {phost}):
        return False
    if not prest or prest == "*":
        return True
    if prest.endswith("/*"):
        return rest.startswith(prest[:-1])
    return rest == prest


def _approved(path: str, patterns: list[str]) -> bool:
    return any(matches(path, p) for p in patterns)


def _git(args: list[str], cwd: str) -> str | None:
    try:
        out = subprocess.run(["git"] + args, cwd=cwd or None, capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    return out.stdout.strip() if out.returncode == 0 else None


def _windows_path(value: str) -> str:
    """/c/wt/x (Git Bash) is C:/wt/x for the git that this hook runs."""
    return re.sub(r"^/([a-zA-Z])(?=/|$)", r"\1:", value) if os.name == "nt" else value


def _is_url(value: str) -> bool:
    return "://" in value or bool(SCP_LIKE.match(value)) or re.match(r"^(?:[a-z]:[\\/]|[.~/\\])", value, re.I) is not None


def _split(args: list[str], push: bool = False) -> tuple[list[str], set[str], bool]:
    """Positional arguments, flags seen and whether configuration was given on the command line."""
    positional, flags, config, i = [], set(), False, 0
    while i < len(args):
        tok = args[i]
        name = "--set-upstream" if push and tok == "-u" else tok.split("=", 1)[0]   # in clone, -u is --upload-pack
        if tok == "--":
            positional += args[i + 1:]
            break
        if name in CONFIG_OPTS:
            config = True
            i += 1 if "=" in tok else 2
            continue
        if tok.startswith("-") and len(tok) > 1:
            flags.add(name)
            if name in VALUE_OPTS and "=" not in tok:
                i += 1
        else:
            positional.append(tok)
        i += 1
    return positional, flags, config


def analyze(command: str, cwd: str = "", run=None) -> list[dict]:
    """Every git network operation of a command: {"op": read|write, "path", "branch", "force", "config", "all"}.
    path None = the destination could not be read."""
    run = run or _git
    found = []
    for segment in allowlist.segments(command):
        try:
            tool, args = allowlist._tool(allowlist.tokenize(segment))
        except ValueError:
            if re.search(r"(?<![\w.-])git(?:\.exe)?\s", segment, re.IGNORECASE):
                found.append({"op": "read", "path": None})
            continue
        if tool != "git":
            continue
        workdir, config, i = cwd, False, 0
        while i < len(args) and args[i].startswith("-"):
            name = args[i].split("=", 1)[0]
            config = config or name in GLOBAL_CONFIG
            if name in GLOBAL_VALUE | GLOBAL_CONFIG and "=" not in args[i]:
                if name == "-C" and i + 1 < len(args):
                    workdir = str(Path(cwd or ".") / _windows_path(args[i + 1]))
                i += 1
            i += 1
        if i >= len(args):
            continue
        sub, rest = args[i].lower(), args[i + 1:]
        if sub == "remote" and rest[:1] == ["update"]:
            sub, rest = "fetch", ["--all"]
        if sub not in READ and sub != "push":
            continue
        positional, flags, cfg = _split(rest, push=sub == "push")
        item = {"op": "write" if sub == "push" else "read", "config": config or cfg,
                "force": bool(flags & FORCE_OPTS) or any(p.startswith("+") for p in positional[1:]),
                "all": bool(flags & {"--mirror", "--all"})}
        if sub == "clone":
            targets = positional[:1]
        elif "--all" in flags and sub != "push":
            targets = (run(["remote"], workdir) or "").split() or [None]
        elif positional:
            targets = positional[:1]
        else:
            upstream = run(["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"], workdir) or ""
            targets = [upstream.split("/", 1)[0] if "/" in upstream else "origin"]
        if sub == "push":
            item["branch"] = _push_branch(positional[1:], flags, workdir, run)
        for target in targets:
            url = None if target is None else target if _is_url(target) else run(
                ["remote", "get-url"] + (["--push"] if sub == "push" else []) + [target], workdir)
            path = None if url is None else repo_path(url)
            if path != "":
                found.append(dict(item, path=path))
    return found


def _push_branch(refspecs: list[str], flags: set[str], workdir: str, run) -> str:
    """The destination branch of a push (the main one if any refspec goes there); '' when it cannot be read."""
    if not refspecs:
        refspecs = ["HEAD"]
    names = []
    for spec in refspecs:
        dst = spec.lstrip("+").split(":")[-1]
        if dst in ("HEAD", "@") or not dst:
            dst = run(["rev-parse", "--abbrev-ref", "HEAD"], workdir) or ""
        names.append(re.sub(r"^refs/heads/", "", dst))
    return next((n for n in names if n.lower() in MAIN_BRANCHES), names[0] if names else "")


def problems(command: str, cwd: str = "", lists: dict | None = None, run=None) -> list[dict]:
    """What needs the person: [{"code", "path", "list", "branch"}]. Codes: not_approved, main, force, config, unknown."""
    lists = load() if lists is None else lists
    out = []
    for item in analyze(command, cwd, run):
        path = item["path"]
        if item.get("config"):
            out.append({"code": "config", "path": path})
        elif path is None:
            out.append({"code": "unknown", "path": None})
        elif item["op"] == "read" and not _approved(path, lists["read"] + lists["write"]):
            out.append({"code": "not_approved", "path": path, "list": LISTS["read"]})
        elif item["op"] == "write":
            if not _approved(path, lists["write"]):
                out.append({"code": "not_approved", "path": path, "list": LISTS["write"]})
            elif item.get("force"):
                out.append({"code": "force", "path": path})
            elif item.get("all") or (item.get("branch") or "").lower() in MAIN_BRANCHES and not _approved(path, lists["main"]):
                out.append({"code": "main", "path": path, "list": LISTS["main"], "branch": item.get("branch") or "main"})
            elif not item.get("branch"):
                out.append({"code": "unknown", "path": path})
    return out


def reason(found: list[dict], goose: bool = False, requests: bool = False) -> str:
    """One message for the person: what the policy stopped, why, and what to do."""
    p = found[0]
    head = "Politica de IMR (AgentGuard): " if goose else "AgentGuard: "
    code, path = p["code"], p.get("path") or "el repositorio"
    if code == "force":
        text = (f"git push --force en {path} esta frenado. Reescribe la historia del repositorio y puede borrar el "
                "trabajo de otros.")
    elif code == "config":
        text = ("el comando git cambia la configuracion en el momento (-c, --upload-pack, --receive-pack), lo que puede "
                "esconder el destino real.")
    elif code == "unknown":
        text = "no se pudo leer a que repositorio o rama va el comando git."
    elif code == "main":
        text = (f"la organizacion no habilito subir a {p.get('branch') or 'main'} en {path}. Subi a una rama de trabajo "
                "y abri un PR, o pedi que el admin habilite \"permitir subir a main\" para esa ruta.")
    else:
        text = f"{path} no esta aprobado por la organizacion para {LABEL[p['list']]} con git."
    if goose:
        if code in ("not_approved", "main") and requests:
            text += (f" Para pedirlo para toda la organizacion: agentguard-check solicitar-host {path} --lista "
                     f"{'git-' + {'git_read': 'bajar', 'git_write': 'subir', 'git_main': 'main'}[p['list']]} "
                     "--motivo \"...\" (puedo armarlo si me das el OK).")
        return head + text + " Si de verdad hace falta, correlo vos a mano en tu terminal (PM-02)."
    if code in ("not_approved", "main") and requests:
        text += " Si lo aceptas, AgentGuard pide a un admin que lo apruebe para toda la organizacion."
    return head + text + " Confirmar solo si es intencional (PM-02)."


def add_request(home: Path, path: str, lista: str, motive: str) -> bool:
    """Queue a request for the console (same file and format as `agentguard-check solicitar-host`). One per path and
    list; False when it was already queued, the list is unknown or the file is full."""
    if lista not in LABEL or not valid_pattern(path):
        return False
    file = home / REQUEST_FILE
    try:
        items = json.loads(file.read_text(encoding="utf-8")) if file.exists() else []
    except (OSError, ValueError):
        items = []
    items = [i for i in items if isinstance(i, dict)] if isinstance(items, list) else []
    if len(items) >= 20 or any(i.get("host") == path and i.get("list") == lista for i in items):
        return False
    items.append({"host": path, "list": lista, "reason": motive[:300]})
    try:
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(json.dumps(items, ensure_ascii=False, indent=1), encoding="utf-8")
    except OSError:
        return False
    return True
