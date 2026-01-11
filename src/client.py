#!/usr/bin/env python3
"""
client_repl.py - interactive REPL client

Commands:
- run <command...>       (stdout only)
- status                 (local + worker session info)
- help
- quit / exit

Encryption:
- Supports server-initiated upgrade (AES-GCM) using SecureChannel
- If server replies "encryption_required", client completes handshake and auto-retries once.
"""

import json
import socket
import time
import uuid

from secure_channel import SecureChannel, compute_sig

SERVER_HOST = "127.0.0.1"
CLIENT_PORT = 9000

SHARED_SECRET = b"CHANGE_ME_TO_A_LONG_RANDOM_SECRET"
MAX_MSG_BYTES = 2 * 1024 * 1024

CLIENT_ID = str(uuid.uuid4())


def build_task(line: str):
    line = line.strip()
    if not line:
        return None

    parts = line.split()
    cmd = parts[0].lower()

    if cmd in ("quit", "exit"):
        return ("__quit__", {})

    if cmd == "help":
        return ("__help__", {})

    if cmd == "status":
        return ("session_info", {})  # worker returns stats for this session

    if cmd == "run":
        command = line[4:] if len(line) > 4 else ""
        return ("run", {"cmd": command})

    return ("__unknown__", {"raw": line})


def print_help():
    print(
        "\nCommands:\n"
        "  run <command...>        - run allow-listed command (stdout only)\n"
        "  status                 - show client + worker/session status\n"
        "  help                   - show this help\n"
        "  quit / exit            - leave\n"
    )


def _print_run_stdout(resp: dict) -> None:
    body = resp.get("body", {})
    if not isinstance(body, dict):
        print("")
        return

    ok = body.get("ok")
    if ok is True:
        result = body.get("result", {})
        out = result.get("stdout", "") if isinstance(result, dict) else ""
        if not isinstance(out, str):
            out = str(out)
        print(out, end="" if out.endswith("\n") or out == "" else "\n")
    else:
        err = body.get("error", "unknown_error")
        print(f"[run error] {err}")


def _handle_control(ch: SecureChannel, msg: dict) -> None:
    body = msg.get("body", {})
    cmd = body.get("cmd")
    if cmd == "start_encryption":
        ch.handle_start_encryption_as_responder(body, my_label=b"client")


def send_task_and_wait(ch: SecureChannel, task: str, args: dict, *, retry_on_encrypt: bool = True) -> dict:
    def _send_one() -> str:
        task_id = str(uuid.uuid4())
        merged_args = dict(args)
        merged_args["client_id"] = CLIENT_ID

        body = {"id": task_id, "task": task, "args": merged_args, "ts": int(time.time())}
        msg = {"type": "task", "body": body, "auth": {"token": "v1", "sig": compute_sig(SHARED_SECRET, body)}}
        ch.send(msg)
        return task_id

    task_id = _send_one()
    retried = False

    while True:
        resp, _ = ch.recv()

        if resp.get("type") == "control":
            _handle_control(ch, resp)
            continue

        if resp.get("type") != "result":
            continue

        body = resp.get("body", {})
        rid = body.get("id") if isinstance(body, dict) else None
        if rid != task_id:
            continue

        if (
            retry_on_encrypt
            and not retried
            and isinstance(body, dict)
            and body.get("ok") is False
            and body.get("error") == "encryption_required"
            and ch.aead is not None
        ):
            retried = True
            task_id = _send_one()
            continue

        return resp


def print_status(local_state: dict, resp: dict, ch: SecureChannel) -> None:
    print("\n=== Client status ===")
    print(f"client_id: {CLIENT_ID}")
    print(f"connected_for: {int(time.time() - local_state['start_ts'])}s")
    print(f"link_encrypted: {bool(ch.aead)}")
    print(f"total_commands: {local_state['total_tasks']}")
    print(f"total_runs: {local_state['total_runs']}")
    print(f"last_command: {local_state['last_command']}")

    body = resp.get("body", {})
    if not isinstance(body, dict) or body.get("ok") is not True:
        print("\n=== Worker/session status ===")
        print(f"[error] {body.get('error') if isinstance(body, dict) else 'bad_response'}\n")
        return

    result = body.get("result", {})
    if not isinstance(result, dict):
        print("\n=== Worker/session status ===\n[error] bad_result\n")
        return

    print("\n=== Worker/session status ===")
    print(f"worker_id: {result.get('worker_id')}")
    print(f"session: {result.get('session')}")
    print(f"uptime_sec: {result.get('uptime_sec')}")
    print(f"container_status: {result.get('container_status')}")
    print(f"cwd: {result.get('cwd')}")
    print(f"total_tasks: {result.get('total_tasks')}")
    print(f"total_runs: {result.get('total_runs')}")
    print(f"last_command: {result.get('last_command')}")
    print("")


def main() -> None:
    local_state = {
        "start_ts": time.time(),
        "total_tasks": 0,
        "total_runs": 0,
        "last_command": None,
    }

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(15)
    sock.connect((SERVER_HOST, CLIENT_PORT))
    sock.settimeout(None)

    ch = SecureChannel(sock, SHARED_SECRET, MAX_MSG_BYTES)

    print(f"[client] connected to {SERVER_HOST}:{CLIENT_PORT}")
    print(f"[client] client_id={CLIENT_ID}")
    print_help()

    while True:
        try:
            line = input("client> ")
        except (EOFError, KeyboardInterrupt):
            print("\n[client] exiting")
            break

        parsed = build_task(line)
        if not parsed:
            continue

        task, args = parsed

        if task == "__quit__":
            break

        if task == "__help__":
            print_help()
            continue

        if task == "__unknown__":
            print("Unknown command. Type 'help'.")
            continue

        # local stats
        local_state["total_tasks"] += 1
        if task == "run":
            local_state["total_runs"] += 1
            local_state["last_command"] = f"run {args.get('cmd','')}"
        elif task == "session_info":
            local_state["last_command"] = "status"
        else:
            local_state["last_command"] = task

        try:
            resp = send_task_and_wait(ch, task, args, retry_on_encrypt=True)
        except Exception as e:
            print(f"[client] connection error: {e}")
            break

        if task == "run":
            _print_run_stdout(resp)
        elif task == "session_info":
            print_status(local_state, resp, ch)
        else:
            print(json.dumps(resp, indent=2))

    try:
        sock.close()
    except Exception:
        pass


if __name__ == "__main__":
    main()
