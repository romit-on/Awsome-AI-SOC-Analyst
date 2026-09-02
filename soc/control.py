"""Manual process control for the portal.

Every action the portal can take is a *job*: a real subprocess, launched
detached, with its stdout/stderr streamed to data/jobs/<id>.log and its
lifecycle recorded in the `jobs` table. The portal never blocks on one, and
every job shows the exact command line it ran — testing/ops transparency.

Jobs are the only place the portal spawns anything; nothing here runs on a
timer. Automation (systemd timer) is intentionally not used in test mode.
"""
from __future__ import annotations

import os
import shlex
import signal
import subprocess
import time
import uuid
from pathlib import Path

from . import settings, state

JOBS_DIR = Path(settings.DATA_DIR) / "jobs"
PY = str(settings.HOME / "venv/bin/python")
POLLER = str(settings.HOME / "poller/poller.py")
RUNNER = str(settings.HOME / "poller/run_investigations.sh")
VERDICT = str(settings.HOME / "bin/verdict.py")
CASE_WRITE = str(settings.HOME / "bin/case_write.py")
ALERT_STATUS = str(settings.HOME / "bin/alert_status.py")

KINDS = {
    "pull":      "Pull alerts (enqueue only)",
    "pull-run":  "Pull alerts + run investigations",
    "run":       "Run investigations from queue",
    "run-one":   "Run one queue item",
    "verdict":   "Re-run verdict",
    "ack":       "Acknowledge alerts",
}


def _env(extra: dict | None = None) -> dict:
    env = dict(os.environ)
    env["AI_SOC_HOME"] = str(settings.HOME)
    env.setdefault("PATH", "/root/.local/bin:/usr/local/bin:/usr/bin:/bin")
    if extra:
        env.update({k: str(v) for k, v in extra.items()})
    return env


def launch(kind: str, argv: list[str], label: str = "", qid: str | None = None,
           env: dict | None = None) -> dict:
    """Start argv detached; record it as a job. Returns the job row."""
    JOBS_DIR.mkdir(parents=True, exist_ok=True)
    jid = f"{time.strftime('%H%M%S')}-{uuid.uuid4().hex[:4]}"
    log = JOBS_DIR / f"{jid}.log"
    cmd = " ".join(shlex.quote(a) for a in argv)
    state.job_create(jid, kind, label or KINDS.get(kind, kind), cmd, str(log), qid)
    with log.open("w") as fh:
        fh.write(f"$ {cmd}\n")
        if env:
            fh.write("# env: " + " ".join(f"{k}={v}" for k, v in env.items()) + "\n")
        fh.write(f"# started {time.strftime('%Y-%m-%d %H:%M:%S')}\n\n")
        fh.flush()
        proc = subprocess.Popen(argv, stdout=fh, stderr=subprocess.STDOUT,
                                cwd=str(settings.HOME), env=_env(env),
                                start_new_session=True)   # survives a portal restart
    state.job_set_pid(jid, proc.pid)
    return state.job_get(jid) or {}


def reap() -> None:
    """Mark finished jobs. Called on every portal page load (cheap).

    Jobs launched by *this* process are collected with waitpid (a finished
    child is a zombie until reaped, and kill(pid,0) succeeds on zombies — so
    liveness alone would never mark a job done). Jobs inherited across a
    portal restart are not our children: fall back to a /proc check.
    """
    for j in state.job_list(limit=50, active_only=True):
        pid = j.get("pid")
        if not pid:
            state.job_finish(j["id"], -1, "done")
            continue
        try:
            wpid, st = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            if not _alive(pid):
                state.job_finish(j["id"], 0, "done")
            continue
        except OSError:
            continue
        if wpid == 0:
            continue                                   # still running
        code = os.WEXITSTATUS(st) if os.WIFEXITED(st) else -1
        state.job_finish(j["id"], code)


def _alive(pid: int) -> bool:
    """True only for a process that is running or sleeping — a zombie is done."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
        return stat.rsplit(") ", 1)[-1].split(" ", 1)[0] != "Z"
    except (OSError, IndexError):
        pass
    try:
        os.kill(pid, 0)
        return True
    except (ProcessLookupError, ValueError):
        return False
    except PermissionError:
        return True


def kill(jid: str) -> str:
    """Stop a job's process group (the runner plus the hermes session under it)."""
    j = state.job_get(jid)
    if not j:
        return "no such job"
    pid = j.get("pid")
    if not pid or not _alive(pid):
        state.job_finish(jid, -1, "done")
        return "already finished"
    try:
        os.killpg(os.getpgid(pid), signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError as e:
            return f"kill failed: {e}"
    state.job_finish(jid, -1, "killed")
    return f"sent SIGTERM to process group {pid}"


def kill_investigation(qid: str) -> str:
    """Kill the hermes session for one queue item and mark it failed."""
    from . import runview
    proc = runview.hermes_processes().get(qid)
    if not proc:
        return "no live hermes process for this run"
    try:
        os.killpg(os.getpgid(proc["pid"]), signal.SIGTERM)
    except OSError:
        try:
            os.kill(proc["pid"], signal.SIGTERM)
        except OSError as e:
            return f"kill failed: {e}"
    state.finish(qid, "failed")
    state.run_finish(qid, "failed")
    return f"killed hermes pid {proc['pid']}; queue item marked failed"


def job_log(jid: str, nbytes: int = 20000) -> str:
    j = state.job_get(jid)
    if not j or not j.get("log"):
        return ""
    p = Path(j["log"])
    try:
        with p.open("rb") as f:
            f.seek(max(0, p.stat().st_size - nbytes))
            return f.read().decode("utf-8", errors="replace")
    except OSError:
        return ""


# --- the actions the portal exposes ----------------------------------------

def _pull_args(since: str | None, max_enqueue: int | None, hold_checkpoint: bool) -> list[str]:
    a: list[str] = []
    if since and since != "checkpoint":
        a += ["--since", since]
    if max_enqueue:
        a += ["--max-enqueue", str(max_enqueue)]
    if hold_checkpoint:
        a += ["--no-checkpoint"]
    return a


def pull(force: bool = False, since: str | None = None, max_enqueue: int | None = None,
         hold_checkpoint: bool = False) -> dict:
    argv = [PY, POLLER, "--no-run"] + _pull_args(since, max_enqueue, hold_checkpoint) \
        + (["--force"] if force else [])
    win = since or "checkpoint"
    return launch("pull", argv, f"Pull alerts since {win} (enqueue only)")


def pull_and_run(limit: int, force: bool = False, since: str | None = None,
                 max_enqueue: int | None = None, hold_checkpoint: bool = False) -> dict:
    argv = [PY, POLLER, "--limit", str(limit)] + _pull_args(since, max_enqueue, hold_checkpoint) \
        + (["--force"] if force else [])
    return launch("pull-run", argv, f"Pull since {since or 'checkpoint'} + run up to {limit}",
                  env={"RUNNER_FORCE": "1"} if force else None)


def run_queue(limit: int, force: bool = False, model: str | None = None,
              timeout: int | None = None) -> dict:
    env: dict = {}
    if force:
        env["RUNNER_FORCE"] = "1"
    if model:
        env["HERMES_MODEL"] = model
    if timeout:
        env["INVESTIGATION_TIMEOUT"] = str(timeout)
    return launch("run", [RUNNER, str(limit)], f"Run up to {limit} from queue", env=env or None)


def run_one(qid: str, force: bool = True, model: str | None = None,
            timeout: int | None = None) -> dict:
    env: dict = {"RUNNER_ONLY_QID": qid}
    if force:
        env["RUNNER_FORCE"] = "1"
    if model:
        env["HERMES_MODEL"] = model
    if timeout:
        env["INVESTIGATION_TIMEOUT"] = str(timeout)
    return launch("run-one", [RUNNER, "1", qid], f"Run {qid}", qid=qid, env=env)


def rerun_verdict(qid: str, tier: str = "auto", model: str | None = None) -> dict:
    run_dir = str(Path(settings.DATA_DIR) / "runs" / qid)
    argv = [PY, VERDICT, run_dir, "--tier", tier] + (["--model", model] if model else [])
    return launch("verdict", argv, f"Re-run verdict ({tier}{'/' + model if model else ''}) for {qid}", qid=qid)


def file_case(qid: str, severity: str = "medium", title: str = "", tags: str = "ai-triaged") -> dict:
    rd = Path(settings.DATA_DIR) / "runs" / qid
    argv = [PY, CASE_WRITE, "create", "--title", title or f"AI: re-filed - {qid}",
            "--md", str(rd / "report.md"), "--severity", severity, "--tags", tags,
            "--finding", str(rd / "finding.json")]
    return launch("case", argv, f"File Kibana case for {qid}", qid=qid)


def acknowledge(qid: str, alert_ids: list[str]) -> dict:
    argv = [PY, ALERT_STATUS, "--ids", ",".join(alert_ids), "--status", "acknowledged", "--queue-id", qid]
    return launch("ack", argv, f"Acknowledge {len(alert_ids)} alert(s) for {qid}", qid=qid)
