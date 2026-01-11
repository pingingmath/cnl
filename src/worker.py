#!/usr/bin/env python3
"""
worker.py - task executor (multi-session) + local REPL + encryption responder.

- Per-session container
- Starts in "/" (root) and persistent cwd begins "/"
- Tracks per-session stats: uptime, last_command, total_tasks, total_runs
- Tasks:
    run (allowed)
    close_session (server-only in practice; server blocks clients)
    admin_status (server-only; server blocks clients)
    session_info (client-safe: returns only its own session stats)
- Worker REPL:
    help, status, sessions, session <id>
"""

import socket
import time
import shlex
import threading
import uuid
from typing import Dict, Any, Optional

import docker
from docker.errors import NotFound, APIError, ImageNotFound

from secure_channel import SecureChannel, compute_sig

SERVER_HOST = "127.0.0.1"
WORKER_PORT = 9001

SHARED_SECRET = b"CHANGE_ME_TO_A_LONG_RANDOM_SECRET"
MAX_MSG_BYTES = 2 * 1024 * 1024

MAX_SESSIONS_PER_WORKER = 3

UBUNTU_IMAGE = "ubuntu:latest"
_CONTAINER_PREFIX = "cnl_"

ALLOWED_BINARIES = {"uname", "whoami", "uptime", "date", "python", "mkdir", "ls", "pwd", "cd"}
MAX_CAPTURE_CHARS = 200_000

_docker = docker.from_env()
WORKER_ID = str(uuid.uuid4())[:8]
WORKER_START = time.time()

_session_containers: Dict[str, str] = {}  # session_id -> container.id
_session_cwds: Dict[str, str] = {}        # session_id -> cwd

_stats_lock = threading.Lock()
_stats: Dict[str, Dict[str, Any]] = {}    # session_id -> stats


def _truncate(s: str) -> str:
    if not isinstance(s, str):
        s = str(s)
    if len(s) <= MAX_CAPTURE_CHARS:
        return s
    return s[:MAX_CAPTURE_CHARS] + "\n...<truncated>...\n"


def _ensure_stats(session_id: str) -> Dict[str, Any]:
    now = time.time()
    with _stats_lock:
        st = _stats.get(session_id)
        if st is None:
            st = {
                "start_ts": now,
                "last_seen_ts": now,
                "last_command": None,
                "total_tasks": 0,
                "total_runs": 0,
            }
            _stats[session_id] = st
        return st


def _record_task(session_id: str, task_name: str, detail: Optional[str] = None) -> None:
    st = _ensure_stats(session_id)
    now = time.time()
    with _stats_lock:
        st["last_seen_ts"] = now
        st["total_tasks"] += 1
        if task_name == "run":
            st["total_runs"] += 1
        st["last_command"] = detail if detail is not None else task_name


def _container_name_for(session_id: str) -> str:
    return f"{_CONTAINER_PREFIX}{session_id}"


def ensure_container_for_session(session_id: str) -> str:
    if not session_id:
        raise ValueError("session_required")

    if session_id not in _session_containers and len(_session_containers) >= MAX_SESSIONS_PER_WORKER:
        raise ValueError("worker_session_limit_reached")

    cid = _session_containers.get(session_id)
    if cid:
        try:
            _docker.containers.get(cid)
            return cid
        except NotFound:
            _session_containers.pop(session_id, None)

    # remove stale name
    name = _container_name_for(session_id)
    try:
        stale = _docker.containers.get(name)
        try:
            stale.remove(force=True)
        except Exception:
            pass
    except NotFound:
        pass

    # ensure image
    try:
        _docker.images.get(UBUNTU_IMAGE)
    except ImageNotFound:
        _docker.images.pull(UBUNTU_IMAGE)

    # ✅ start at "/" (root)
    container = _docker.containers.run(
        UBUNTU_IMAGE,
        command=["sh", "-lc", "chmod 1777 /tmp && sleep infinity"],
        detach=True,
        remove=True,
        name=name,
        network_disabled=True,
        read_only=False,
        tmpfs={"/tmp": "rw,noexec,nosuid,size=64m"},
        cap_drop=["ALL"],
        security_opt=["no-new-privileges"],
        mem_limit="512m",
        pids_limit=256,
        nano_cpus=1_000_000_000,
        working_dir="/",
    )

    _session_containers[session_id] = container.id
    _session_cwds[session_id] = "/"
    _ensure_stats(session_id)
    return container.id


def destroy_container_for_session(session_id: str) -> bool:
    cid = _session_containers.pop(session_id, None)
    _session_cwds.pop(session_id, None)
    with _stats_lock:
        _stats.pop(session_id, None)

    if not cid:
        try:
            c = _docker.containers.get(_container_name_for(session_id))
        except NotFound:
            return False
        try:
            c.remove(force=True)
            return True
        except Exception:
            return False

    try:
        c = _docker.containers.get(cid)
    except NotFound:
        return False
    try:
        c.remove(force=True)
        return True
    except Exception:
        return False


# -----------------------
# Tasks
# -----------------------
def task_run(args: dict) -> dict:
    session_id = args.get("session")
    if not session_id:
        raise ValueError("session_required")

    cmd = args.get("cmd")
    if isinstance(cmd, str):
        cmd_list = shlex.split(cmd)
        cmd_str = cmd
    elif isinstance(cmd, list) and all(isinstance(x, str) for x in cmd):
        cmd_list = cmd
        cmd_str = " ".join(shlex.quote(x) for x in cmd_list)
    else:
        raise ValueError("cmd_must_be_string_or_list")

    if not cmd_list:
        raise ValueError("empty_cmd")

    exe = cmd_list[0]
    if exe not in ALLOWED_BINARIES:
        raise ValueError("command_not_allowed")

    _record_task(session_id, "run", cmd_str)

    cid = ensure_container_for_session(session_id)
    container = _docker.containers.get(cid)
    workdir = _session_cwds.get(session_id, "/")

    # persistent cd
    if exe == "cd":
        target = cmd_list[1] if len(cmd_list) > 1 else "/"
        res = container.exec_run(["sh", "-lc", f"cd {shlex.quote(target)} && pwd"], workdir=workdir, demux=True)
        stdout_b, stderr_b = res.output or (b"", b"")
        stdout = stdout_b.decode("utf-8", errors="replace") if stdout_b else ""
        stderr = stderr_b.decode("utf-8", errors="replace") if stderr_b else ""
        if res.exit_code == 0 and stdout.strip():
            _session_cwds[session_id] = stdout.strip().splitlines()[0]
        return {
            "session": session_id,
            "cmd": ["cd", target],
            "returncode": res.exit_code,
            "stdout": _truncate(stdout),
            "stderr": _truncate(stderr),
            "cwd": _session_cwds.get(session_id),
            "worker_id": WORKER_ID,
        }

    try:
        res = container.exec_run(["sh", "-lc", cmd_str], workdir=workdir, demux=True)
    except APIError as e:
        raise ValueError(f"docker_exec_failed:{getattr(e, 'explanation', str(e))}")

    stdout_b, stderr_b = res.output or (b"", b"")
    stdout = stdout_b.decode("utf-8", errors="replace") if stdout_b else ""
    stderr = stderr_b.decode("utf-8", errors="replace") if stderr_b else ""

    return {
        "session": session_id,
        "cmd": cmd_list,
        "returncode": res.exit_code,
        "stdout": _truncate(stdout),
        "stderr": _truncate(stderr),
        "cwd": _session_cwds.get(session_id),
        "worker_id": WORKER_ID,
    }


def task_close_session(args: dict) -> dict:
    session_id = args.get("session")
    if not session_id:
        return {"session": None, "closed": False, "removed": False}
    removed = destroy_container_for_session(session_id)
    return {"session": session_id, "closed": True, "removed": removed}


def task_admin_status(args: dict) -> dict:
    now = time.time()

    with _stats_lock:
        items = list(_stats.items())

    sessions_out = []
    for sid, st in items:
        uptime = int(now - st.get("start_ts", now))
        cid = _session_containers.get(sid)
        cwd = _session_cwds.get(sid, "/")
        c_status = None
        if cid:
            try:
                c_status = _docker.containers.get(cid).status
            except NotFound:
                c_status = "not_found"

        sessions_out.append({
            "session": sid,
            "uptime_sec": uptime,
            "total_tasks": int(st.get("total_tasks", 0)),
            "total_runs": int(st.get("total_runs", 0)),
            "last_command": st.get("last_command"),
            "container_status": c_status,
            "cwd": cwd,
        })

    sessions_out.sort(key=lambda x: (x["total_tasks"], x["uptime_sec"]), reverse=True)

    return {
        "worker_id": WORKER_ID,
        "worker_uptime_sec": int(now - WORKER_START),
        "session_count": len(sessions_out),
        "sessions": sessions_out,
    }


def task_session_info(args: dict) -> dict:
    session_id = args.get("session")
    if not session_id:
        raise ValueError("session_required")

    now = time.time()
    st = _ensure_stats(session_id)

    with _stats_lock:
        uptime = int(now - st.get("start_ts", now))
        total_tasks = int(st.get("total_tasks", 0))
        total_runs = int(st.get("total_runs", 0))
        last_cmd = st.get("last_command")

    cid = _session_containers.get(session_id)
    cwd = _session_cwds.get(session_id, "/")
    c_status = None
    if cid:
        try:
            c_status = _docker.containers.get(cid).status
        except NotFound:
            c_status = "not_found"

    return {
        "worker_id": WORKER_ID,
        "session": session_id,
        "uptime_sec": uptime,
        "total_tasks": total_tasks,
        "total_runs": total_runs,
        "last_command": last_cmd,
        "container_status": c_status,
        "cwd": cwd,
    }


TASKS = {
    "run": task_run,
    "close_session": task_close_session,
    "admin_status": task_admin_status,   # server-only (server blocks clients)
    "session_info": task_session_info,   # client-safe (only self session)
}


# -----------------------
# Worker REPL
# -----------------------
def _print_help() -> None:
    print(
        "\nWorker commands:\n"
        "  help\n"
        "  status\n"
        "  sessions\n"
        "  session <session_id>\n"
    )


def worker_repl() -> None:
    _print_help()
    while True:
        try:
            line = input("worker> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n[worker] stdin closed")
            return

        if not line:
            continue

        parts = line.split()
        cmd = parts[0].lower()

        if cmd == "help":
            _print_help()
            continue

        if cmd == "status":
            now = time.time()
            with _stats_lock:
                s_count = len(_stats)
            print(f"worker_id={WORKER_ID} uptime={int(now-WORKER_START)}s sessions={s_count} containers={len(_session_containers)}")
            continue

        if cmd == "sessions":
            now = time.time()
            with _stats_lock:
                items = list(_stats.items())

            if not items:
                print("No sessions.")
                continue

            items.sort(key=lambda kv: kv[1].get("last_seen_ts", 0), reverse=True)
            for sid, st in items:
                up = int(now - st.get("start_ts", now))
                print(
                    f"- {sid} up={up}s tasks={st.get('total_tasks')} runs={st.get('total_runs')} "
                    f"last='{st.get('last_command')}' cwd={_session_cwds.get(sid,'/')} container={_session_containers.get(sid)}"
                )
            continue

        if cmd == "session" and len(parts) >= 2:
            sid = parts[1]
            now = time.time()
            with _stats_lock:
                st = _stats.get(sid)
            if not st:
                print("Unknown session.")
                continue
            up = int(now - st.get("start_ts", now))
            print(f"session={sid}")
            print(f"  uptime={up}s")
            print(f"  total_tasks={st.get('total_tasks')}")
            print(f"  total_runs={st.get('total_runs')}")
            print(f"  last_command={st.get('last_command')}")
            print(f"  cwd={_session_cwds.get(sid,'/')}")
            cid = _session_containers.get(sid)
            if cid:
                try:
                    c = _docker.containers.get(cid)
                    print(f"  container_id={cid} name={c.name} status={c.status}")
                except NotFound:
                    print("  container=not_found")
            else:
                print("  container=None")
            continue

        print("Unknown command. Type 'help'.")


# -----------------------
# Main
# -----------------------
def main() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(15)
    sock.connect((SERVER_HOST, WORKER_PORT))
    sock.settimeout(None)

    ch = SecureChannel(sock, SHARED_SECRET, MAX_MSG_BYTES)
    print(f"[worker] connected to server {SERVER_HOST}:{WORKER_PORT} worker_id={WORKER_ID}")

    threading.Thread(target=worker_repl, daemon=True).start()

    while True:
        msg, was_enc = ch.recv()

        # handshake control
        if msg.get("type") == "control":
            body = msg.get("body", {})
            cmd = body.get("cmd")
            if cmd == "start_encryption":
                ch.handle_start_encryption_as_responder(body, my_label=b"worker")
            continue

        if msg.get("type") != "task":
            continue

        # if encrypted, reject plaintext tasks
        if ch.aead is not None and not was_enc:
            continue

        body = msg.get("body", {})
        task_id = body.get("id")
        task_name = body.get("task")
        args = body.get("args", {})

        resp_body = {"id": task_id, "ok": True, "result": None, "error": None}
        try:
            if task_name not in TASKS:
                raise ValueError("unknown_task")
            if not isinstance(args, dict):
                raise ValueError("args_not_dict")
            resp_body["result"] = TASKS[task_name](args)
        except Exception as e:
            resp_body["ok"] = False
            resp_body["error"] = str(e)

        resp = {"type": "result", "body": resp_body, "auth": {"token": "v1", "sig": compute_sig(SHARED_SECRET, resp_body)}}
        ch.send(resp)


if __name__ == "__main__":
    main()
