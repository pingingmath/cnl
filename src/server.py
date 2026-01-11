#!/usr/bin/env python3
"""
server.py - Multi-worker TCP relay server + stdin REPL + optional encryption.

Features:
- Multiple worker connections (pool)
- Assign each client session to a worker (sticky)
- Max 3 sessions per worker
- Client cannot call close_session or admin_* tasks
- On client disconnect: server sends close_session to the assigned worker
- Optional encryption upgrades:
    - encrypt client on/off: require client<->server encryption
    - encrypt worker on/off: require server<->worker encryption
- Server REPL commands:
    help, status, workers, sessions, workerstats, encrypt client on|off, encrypt worker on|off
"""

import socket
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Dict, Optional, Tuple, List, Any

from secure_channel import SecureChannel, compute_sig

SERVER_HOST = "127.0.0.1"
CLIENT_PORT = 9000
WORKER_PORT = 9001

SHARED_SECRET = b"CHANGE_ME_TO_A_LONG_RANDOM_SECRET"
MAX_MSG_BYTES = 2 * 1024 * 1024

MAX_SESSIONS_PER_WORKER = 3
ADMIN_TIMEOUT_SEC = 3.0

# Encryption toggles (controlled by server stdin)
_encrypt_client_required = False
_encrypt_worker_required = False


@dataclass
class WorkerInfo:
    worker_id: str
    ch: SecureChannel
    addr: Tuple[str, int]
    connected_ts: float = field(default_factory=time.time)
    last_seen_ts: float = field(default_factory=time.time)

    sessions: set = field(default_factory=set)

    outbox_lock: threading.Lock = field(default_factory=threading.Lock)
    outbox: List[dict] = field(default_factory=list)


_workers_lock = threading.Lock()
_workers: Dict[str, WorkerInfo] = {}  # worker_id -> WorkerInfo

_session_lock = threading.Lock()
_session_to_worker: Dict[str, str] = {}  # session_id -> worker_id

_clients_lock = threading.Lock()
_clients: Dict[str, SecureChannel] = {}   # session_id -> client channel
_client_meta: Dict[str, dict] = {}        # session_id -> {addr, connected_ts, client_id?}

_pending_lock = threading.Lock()
_pending_clients: Dict[str, Tuple[SecureChannel, str]] = {}  # task_id -> (client_ch, worker_id)

_admin_lock = threading.Lock()
_admin_waiters: Dict[str, "AdminWaiter"] = {}  # task_id -> waiter


@dataclass
class AdminWaiter:
    event: threading.Event
    response: Optional[dict] = None


# -----------------------
# Basic helpers
# -----------------------
def _send_result_error(client_ch: SecureChannel, task_id: str, error: str) -> None:
    body = {"id": task_id, "ok": False, "error": error}
    msg = {"type": "result", "body": body, "auth": {"token": "v1", "sig": compute_sig(SHARED_SECRET, body)}}
    try:
        client_ch.send(msg)
    except Exception:
        pass


def _add_pending(task_id: str, client_ch: SecureChannel, worker_id: str) -> None:
    with _pending_lock:
        _pending_clients[task_id] = (client_ch, worker_id)


def _pop_pending(task_id: str) -> Optional[Tuple[SecureChannel, str]]:
    with _pending_lock:
        return _pending_clients.pop(task_id, None)


def _drop_all_for_client(client_ch: SecureChannel) -> None:
    with _pending_lock:
        dead = [tid for tid, (ch, _wid) in _pending_clients.items() if ch is client_ch]
        for tid in dead:
            _pending_clients.pop(tid, None)


def _get_worker(wid: str) -> Optional[WorkerInfo]:
    with _workers_lock:
        return _workers.get(wid)


def _choose_worker_for_new_session() -> Optional[str]:
    with _workers_lock:
        candidates = [w for w in _workers.values() if len(w.sessions) < MAX_SESSIONS_PER_WORKER]
        if not candidates:
            return None
        candidates.sort(key=lambda w: (len(w.sessions), w.connected_ts))
        return candidates[0].worker_id


def _assign_worker(session_id: str) -> Optional[str]:
    with _session_lock:
        existing = _session_to_worker.get(session_id)
        if existing:
            return existing
        wid = _choose_worker_for_new_session()
        if wid is None:
            return None
        _session_to_worker[session_id] = wid

    w = _get_worker(wid)
    if w:
        w.sessions.add(session_id)
    return wid


def _unassign_worker(session_id: str) -> Optional[str]:
    with _session_lock:
        wid = _session_to_worker.pop(session_id, None)
    if wid:
        w = _get_worker(wid)
        if w:
            w.sessions.discard(session_id)
    return wid


# -----------------------
# Encryption helpers
# -----------------------
def _maybe_start_worker_encryption(w: WorkerInfo) -> None:
    if not _encrypt_worker_required:
        return
    if w.ch.aead is not None:
        return
    if w.ch.pending is not None:
        return
    # Server initiates encryption on the server<->worker link
    w.ch.start_encryption(purpose="worker_link", initiator_label=b"server", responder_label=b"worker")


def _flush_worker_outbox(w: WorkerInfo) -> None:
    if w.ch.aead is None:
        return
    with w.outbox_lock:
        batch = list(w.outbox)
        w.outbox.clear()
    for msg in batch:
        try:
            w.ch.send(msg)
        except Exception:
            # fail pending client if possible
            body = msg.get("body", {})
            tid = body.get("id")
            if isinstance(tid, str):
                pending = _pop_pending(tid)
                if pending:
                    client_ch, _ = pending
                    _send_result_error(client_ch, tid, "worker_send_failed")


def _send_to_worker_or_queue(w: WorkerInfo, msg: dict, task_id: str, client_ch: SecureChannel) -> None:
    # If worker encryption required and not yet up, queue until handshake completes
    if _encrypt_worker_required and w.ch.aead is None:
        _maybe_start_worker_encryption(w)
        _add_pending(task_id, client_ch, w.worker_id)
        with w.outbox_lock:
            w.outbox.append(msg)
        return

    _add_pending(task_id, client_ch, w.worker_id)
    try:
        w.ch.send(msg)
    except Exception:
        _pop_pending(task_id)
        _send_result_error(client_ch, task_id, "worker_send_failed")


# -----------------------
# Worker admin request/response
# -----------------------
def _send_admin_task(w: WorkerInfo, task: str, args: dict) -> dict:
    task_id = str(uuid.uuid4())
    body = {"id": task_id, "task": task, "args": args, "ts": int(time.time())}
    msg = {"type": "task", "body": body, "auth": {"token": "v1", "sig": compute_sig(SHARED_SECRET, body)}}

    waiter = AdminWaiter(event=threading.Event())
    with _admin_lock:
        _admin_waiters[task_id] = waiter

    try:
        # Admin tasks go over the same channel (encrypted if enabled)
        if _encrypt_worker_required and w.ch.aead is None:
            _maybe_start_worker_encryption(w)
            with w.outbox_lock:
                w.outbox.append(msg)
        else:
            w.ch.send(msg)
    except Exception as e:
        with _admin_lock:
            _admin_waiters.pop(task_id, None)
        return {"type": "result", "body": {"id": task_id, "ok": False, "error": f"admin_send_failed:{e}"}}

    ok = waiter.event.wait(timeout=ADMIN_TIMEOUT_SEC)
    with _admin_lock:
        _admin_waiters.pop(task_id, None)

    if not ok or waiter.response is None:
        return {"type": "result", "body": {"id": task_id, "ok": False, "error": "admin_timeout"}}
    return waiter.response


# -----------------------
# Close session (only on disconnect)
# -----------------------
def _notify_close_session(worker_id: str, session_id: str) -> None:
    w = _get_worker(worker_id)
    if not w:
        return
    body = {
        "id": str(uuid.uuid4()),
        "task": "close_session",
        "args": {"session": session_id},
        "ts": int(time.time()),
    }
    msg = {"type": "task", "body": body, "auth": {"token": "v1", "sig": compute_sig(SHARED_SECRET, body)}}
    try:
        _send_to_worker_or_queue(w, msg, body["id"], client_ch=None)  # type: ignore
    except Exception:
        pass


# -----------------------
# Worker handling
# -----------------------
def worker_reader(w: WorkerInfo) -> None:
    print(f"[server] worker connected {w.worker_id} from {w.addr}")

    # If required, initiate encryption immediately
    _maybe_start_worker_encryption(w)

    try:
        while True:
            msg, was_enc = w.ch.recv()
            w.last_seen_ts = time.time()

            # Handle encryption handshake control messages
            if msg.get("type") == "control":
                body = msg.get("body", {})
                cmd = body.get("cmd")
                if cmd == "start_encryption_ack":
                    w.ch.handle_start_encryption_ack_as_initiator(body)
                    _flush_worker_outbox(w)
                elif cmd == "start_encryption":
                    # Rare: worker initiates; allow server to respond as responder
                    w.ch.handle_start_encryption_as_responder(body, my_label=b"server")
                continue

            if msg.get("type") != "result":
                continue

            # If encryption is required and established, reject plaintext results
            if _encrypt_worker_required and w.ch.aead is not None and not was_enc:
                continue

            body = msg.get("body", {})
            task_id = body.get("id")
            if not isinstance(task_id, str):
                continue

            # 1) pending client task?
            pending = _pop_pending(task_id)
            if pending:
                client_ch, _wid = pending
                try:
                    client_ch.send(msg)
                except Exception:
                    pass
                continue

            # 2) pending admin waiter?
            with _admin_lock:
                waiter = _admin_waiters.get(task_id)
            if waiter:
                waiter.response = msg
                waiter.event.set()
                continue

    except Exception as e:
        print(f"[server] worker reader ended {w.worker_id}: {e}")
    finally:
        # remove worker
        with _workers_lock:
            _workers.pop(w.worker_id, None)

        # unassign sessions attached to this worker
        with _session_lock:
            sessions = [sid for sid, wid in _session_to_worker.items() if wid == w.worker_id]
            for sid in sessions:
                _session_to_worker.pop(sid, None)

        print(f"[server] worker disconnected {w.worker_id}")


def worker_acceptor() -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((SERVER_HOST, WORKER_PORT))
    srv.listen(10)
    print(f"[server] listening for workers on {SERVER_HOST}:{WORKER_PORT}")

    while True:
        wsock, addr = srv.accept()
        wsock.settimeout(None)
        wch = SecureChannel(wsock, SHARED_SECRET, MAX_MSG_BYTES)
        wid = str(uuid.uuid4())[:8]
        w = WorkerInfo(worker_id=wid, ch=wch, addr=addr)
        with _workers_lock:
            _workers[wid] = w
        threading.Thread(target=worker_reader, args=(w,), daemon=True).start()


# -----------------------
# Client handling
# -----------------------
def handle_client(csock: socket.socket, addr, session_id: str) -> None:
    ch = SecureChannel(csock, SHARED_SECRET, MAX_MSG_BYTES)

    with _clients_lock:
        _clients[session_id] = ch
        _client_meta[session_id] = {"addr": addr, "connected_ts": time.time(), "client_id": None}

    print(f"[server] client connected from {addr} session={session_id}")

    try:
        while True:
            msg, was_enc = ch.recv()

            # handle control (encryption handshake)
            if msg.get("type") == "control":
                body = msg.get("body", {})
                cmd = body.get("cmd")
                if cmd == "start_encryption_ack":
                    ch.handle_start_encryption_ack_as_initiator(body)
                elif cmd == "start_encryption":
                    # Rare: client initiates; allow response
                    ch.handle_start_encryption_as_responder(body, my_label=b"server")
                continue

            if msg.get("type") != "task":
                continue

            # enforce client encryption if required
            if _encrypt_client_required:
                if ch.aead is None:
                    # trigger handshake and ask client to retry
                    ch.start_encryption(purpose="client_link", initiator_label=b"server", responder_label=b"client")
                    body = msg.get("body", {})
                    tid = body.get("id") if isinstance(body, dict) else "unknown"
                    if isinstance(tid, str):
                        _send_result_error(ch, tid, "encryption_required")
                    continue
                else:
                    if not was_enc:
                        body = msg.get("body", {})
                        tid = body.get("id") if isinstance(body, dict) else "unknown"
                        if isinstance(tid, str):
                            _send_result_error(ch, tid, "plaintext_not_allowed")
                        break

            body = msg.get("body", {})
            task_id = body.get("id")
            if not isinstance(task_id, str):
                continue

            task_name = body.get("task")
            if not isinstance(task_name, str):
                _send_result_error(ch, task_id, "bad_task_name")
                continue

            # forbid client-triggered deletion
            if task_name == "close_session":
                _send_result_error(ch, task_id, "forbidden_task")
                continue

            # forbid admin tasks from clients
            if task_name.startswith("admin_"):
                _send_result_error(ch, task_id, "forbidden_task")
                continue

            # capture client_id (sent by client in args)
            args = body.get("args", {})
            if not isinstance(args, dict):
                args = {}
            cid = args.get("client_id")
            if isinstance(cid, str):
                with _clients_lock:
                    if _client_meta.get(session_id, {}).get("client_id") is None:
                        _client_meta[session_id]["client_id"] = cid

            # assign worker (sticky)
            wid = None
            with _session_lock:
                wid = _session_to_worker.get(session_id)
            if wid is None or _get_worker(wid) is None:
                wid = _assign_worker(session_id)
            if wid is None:
                _send_result_error(ch, task_id, "no_worker_capacity")
                continue

            w = _get_worker(wid)
            if not w:
                _send_result_error(ch, task_id, "no_worker_connected")
                continue

            # attach server session id into args for container scoping
            args["session"] = session_id
            body["args"] = args

            # re-sign after mutation
            msg["body"] = body
            msg["auth"] = {"token": "v1", "sig": compute_sig(SHARED_SECRET, body)}

            # send to worker (queue if worker encryption is required and not ready)
            _send_to_worker_or_queue(w, msg, task_id, ch)

    except Exception as e:
        print(f"[server] client handler ended session={session_id}: {e}")
    finally:
        _drop_all_for_client(ch)

        wid = _unassign_worker(session_id)
        if wid:
            # ONLY on disconnect
            _notify_close_session(wid, session_id)

        with _clients_lock:
            _clients.pop(session_id, None)
            _client_meta.pop(session_id, None)

        try:
            csock.close()
        except Exception:
            pass

        print(f"[server] client disconnected {addr} session={session_id}")


def client_acceptor() -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((SERVER_HOST, CLIENT_PORT))
    srv.listen(50)
    print(f"[server] listening for clients on {SERVER_HOST}:{CLIENT_PORT}")

    while True:
        csock, addr = srv.accept()
        csock.settimeout(None)
        session_id = str(uuid.uuid4())
        threading.Thread(target=handle_client, args=(csock, addr, session_id), daemon=True).start()


# -----------------------
# Server REPL
# -----------------------
def _print_server_help() -> None:
    print(
        "\nServer commands:\n"
        "  help\n"
        "  status\n"
        "  workers\n"
        "  sessions\n"
        "  workerstats\n"
        "  encrypt client on|off\n"
        "  encrypt worker on|off\n"
    )


def server_repl() -> None:
    global _encrypt_client_required, _encrypt_worker_required
    _print_server_help()

    while True:
        try:
            line = input("server> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n[server] stdin closed")
            return

        if not line:
            continue

        parts = line.split()
        cmd = parts[0].lower()

        if cmd == "help":
            _print_server_help()
            continue

        if cmd == "status":
            with _workers_lock:
                w_count = len(_workers)
                loads = [len(w.sessions) for w in _workers.values()]
                enc = [("enc" if w.ch.aead else "plain") for w in _workers.values()]
            with _clients_lock:
                c_count = len(_clients)
            print(
                f"workers={w_count} clients={c_count} max_per_worker={MAX_SESSIONS_PER_WORKER} "
                f"encrypt_client_required={_encrypt_client_required} encrypt_worker_required={_encrypt_worker_required} "
                f"worker_loads={loads} worker_links={enc}"
            )
            continue

        if cmd == "encrypt" and len(parts) >= 3:
            target = parts[1].lower()
            mode = parts[2].lower()
            on = mode in ("on", "1", "true", "yes", "enable", "enabled")

            if target == "client":
                _encrypt_client_required = on
                print(f"[server] encrypt client => {on}")
                continue

            if target in ("worker", "server"):
                _encrypt_worker_required = on
                print(f"[server] encrypt worker => {on}")

                # If turned on, initiate handshake for all connected workers
                if on:
                    with _workers_lock:
                        ws = list(_workers.values())
                    for w in ws:
                        _maybe_start_worker_encryption(w)
                continue

        if cmd == "workers":
            now = time.time()
            with _workers_lock:
                if not _workers:
                    print("No workers connected.")
                    continue
                for w in _workers.values():
                    up = int(now - w.connected_ts)
                    idle = int(now - w.last_seen_ts)
                    link = "enc" if w.ch.aead else "plain"
                    print(
                        f"- worker={w.worker_id} addr={w.addr} link={link} "
                        f"sessions={len(w.sessions)}/{MAX_SESSIONS_PER_WORKER} up={up}s last_seen={idle}s_ago"
                    )
            continue

        if cmd == "sessions":
            now = time.time()
            with _clients_lock, _session_lock:
                if not _clients:
                    print("No clients connected.")
                    continue
                for sid, meta in _client_meta.items():
                    wid = _session_to_worker.get(sid)
                    age = int(now - meta.get("connected_ts", now))
                    print(
                        f"- session={sid} client_id={meta.get('client_id')} addr={meta.get('addr')} "
                        f"connected={age}s_ago worker={wid}"
                    )
            continue

        if cmd == "workerstats":
            with _workers_lock:
                workers = list(_workers.values())
            if not workers:
                print("No workers connected.")
                continue

            for w in workers:
                resp = _send_admin_task(w, "admin_status", {})
                body = resp.get("body", {})
                if not isinstance(body, dict) or body.get("ok") is not True:
                    print(f"\n== Worker {w.worker_id} ({w.addr}) ==\n  [error] {body.get('error')}")
                    continue

                result = body.get("result", {})
                print(f"\n== Worker {w.worker_id} ({w.addr}) ==")
                print(f"  worker_uptime={result.get('worker_uptime_sec')}s sessions={result.get('session_count')}")

                sessions = result.get("sessions", [])
                for s in sessions:
                    print(
                        f"  - session={s.get('session')}"
                        f" up={s.get('uptime_sec')}s"
                        f" tasks={s.get('total_tasks')}"
                        f" runs={s.get('total_runs')}"
                        f" last='{s.get('last_command')}'"
                        f" container={s.get('container_status')}"
                        f" cwd={s.get('cwd')}"
                    )
            continue

        print("Unknown command. Type 'help'.")


def main() -> None:
    threading.Thread(target=worker_acceptor, daemon=True).start()
    threading.Thread(target=server_repl, daemon=True).start()
    client_acceptor()


if __name__ == "__main__":
    main()
