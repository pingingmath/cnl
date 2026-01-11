#!/usr/bin/env python3
"""
secure_channel.py

- Length-prefixed JSON framing
- HMAC auth over msg["body"] (same as your current design)
- Optional upgrade to AES-GCM encryption with a PSK-derived key

Encrypted messages are wrapped as:
  {"type":"enc","body":{"seq":N,"ct":"<base64>"},"auth":{"token":"v1","sig":"..."}}

Handshake (plaintext control messages, still HMAC-authenticated):
  start_encryption      (initiator -> responder)
  start_encryption_ack  (responder -> initiator)

Requires:
  pip install cryptography
"""

from __future__ import annotations

import base64
import hmac
import hashlib
import json
import os
import socket
import struct
import time
import uuid
from dataclasses import dataclass
from typing import Optional, Tuple, Any, Dict

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except Exception:  # pragma: no cover
    AESGCM = None


# -----------------------
# Framing (length-prefixed JSON)
# -----------------------
def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("socket closed")
        buf += chunk
    return buf


def recv_frame(sock: socket.socket, max_bytes: int) -> dict:
    header = _recv_exact(sock, 4)
    (length,) = struct.unpack("!I", header)
    if length <= 0 or length > max_bytes:
        raise ValueError(f"invalid message length: {length}")
    payload = _recv_exact(sock, length)
    return json.loads(payload.decode("utf-8"))


def send_frame(sock: socket.socket, msg: dict, max_bytes: int) -> None:
    data = json.dumps(msg, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(data) > max_bytes:
        raise ValueError("message too large")
    sock.sendall(struct.pack("!I", len(data)) + data)


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")


# -----------------------
# HMAC auth over body
# -----------------------
def compute_sig(secret: bytes, body: dict) -> str:
    return hmac.new(secret, _canonical(body), hashlib.sha256).hexdigest()


def verify_msg(secret: bytes, msg: dict) -> Tuple[bool, str]:
    if not isinstance(msg, dict):
        return False, "msg_not_dict"
    body = msg.get("body")
    auth = msg.get("auth")
    if not isinstance(body, dict):
        return False, "missing_body"
    if not isinstance(auth, dict):
        return False, "missing_auth"
    if auth.get("token") != "v1":
        return False, "bad_token"
    sig = auth.get("sig")
    if not isinstance(sig, str):
        return False, "missing_sig"
    exp = compute_sig(secret, body)
    if not hmac.compare_digest(sig, exp):
        return False, "bad_sig"
    return True, ""


def make_signed_message(msg_type: str, body: dict, secret: bytes) -> dict:
    return {"type": msg_type, "body": body, "auth": {"token": "v1", "sig": compute_sig(secret, body)}}


def make_control(secret: bytes, cmd: str, **fields: Any) -> dict:
    body = {"id": str(uuid.uuid4()), "cmd": cmd, "ts": int(time.time())}
    body.update(fields)
    return make_signed_message("control", body, secret)


# -----------------------
# Encryption upgrade (AES-GCM)
# -----------------------
def _require_crypto() -> None:
    if AESGCM is None:
        raise RuntimeError("cryptography not installed. Run: pip install cryptography")


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


def _derive_keys(secret: bytes, purpose: bytes, initiator_nonce: bytes, responder_nonce: bytes,
                 initiator_label: bytes, responder_label: bytes) -> Tuple[bytes, bytes]:
    """
    Returns:
      (key_initiator_to_responder, key_responder_to_initiator)
    """
    info = b"enc-v1|" + purpose + b"|" + initiator_nonce + responder_nonce
    prk = hmac.new(secret, info, hashlib.sha256).digest()
    k_i2r = hmac.new(prk, initiator_label + b"->" + responder_label, hashlib.sha256).digest()
    k_r2i = hmac.new(prk, responder_label + b"->" + initiator_label, hashlib.sha256).digest()
    return k_i2r, k_r2i


@dataclass
class AEADState:
    send_key: bytes
    recv_key: bytes
    send_prefix: bytes  # 4 bytes
    recv_prefix: bytes  # 4 bytes
    send_seq: int = 0
    recv_seq: int = 0

    def __post_init__(self) -> None:
        _require_crypto()
        if len(self.send_key) not in (16, 24, 32) or len(self.recv_key) not in (16, 24, 32):
            raise ValueError("bad_aesgcm_key_len")
        if len(self.send_prefix) != 4 or len(self.recv_prefix) != 4:
            raise ValueError("bad_nonce_prefix_len")

    def encrypt_inner(self, inner_msg: dict, secret: bytes) -> dict:
        seq = self.send_seq
        self.send_seq += 1

        seq_bytes = seq.to_bytes(8, "big", signed=False)
        nonce = self.send_prefix + seq_bytes  # 12 bytes
        pt = _canonical(inner_msg)
        ct = AESGCM(self.send_key).encrypt(nonce, pt, seq_bytes)

        body = {"seq": seq, "ct": _b64e(ct)}
        return make_signed_message("enc", body, secret)

    def decrypt_outer(self, outer_msg: dict) -> dict:
        body = outer_msg.get("body", {})
        if not isinstance(body, dict):
            raise ValueError("enc_missing_body")

        seq = body.get("seq")
        ct_b64 = body.get("ct")
        if not isinstance(seq, int) or not isinstance(ct_b64, str):
            raise ValueError("enc_bad_fields")

        if seq != self.recv_seq:
            raise ValueError("bad_seq")

        self.recv_seq += 1
        seq_bytes = seq.to_bytes(8, "big", signed=False)
        nonce = self.recv_prefix + seq_bytes

        ct = _b64d(ct_b64)
        pt = AESGCM(self.recv_key).decrypt(nonce, ct, seq_bytes)
        inner = json.loads(pt.decode("utf-8"))
        if not isinstance(inner, dict):
            raise ValueError("inner_not_dict")
        return inner


@dataclass
class PendingHandshake:
    purpose: str
    initiator_nonce: bytes
    initiator_prefix: bytes
    initiator_label: bytes
    responder_label: bytes


class SecureChannel:
    """
    Wraps a socket. Always verifies HMAC on received frames.
    If AEAD is enabled, wraps outgoing msgs into "enc" frames and decrypts incoming "enc" frames.
    """
    def __init__(self, sock: socket.socket, shared_secret: bytes, max_msg_bytes: int) -> None:
        self.sock = sock
        self.secret = shared_secret
        self.max_msg_bytes = max_msg_bytes

        self.aead: Optional[AEADState] = None
        self.pending: Optional[PendingHandshake] = None

        # Only needed because multiple threads can send (server worker thread + client handler thread).
        # Readers are single-threaded per socket in this design.
        import threading
        self._send_lock = threading.Lock()

    def send(self, msg: dict, *, force_plain: bool = False) -> None:
        with self._send_lock:
            if self.aead is not None and not force_plain:
                outer = self.aead.encrypt_inner(msg, self.secret)
                send_frame(self.sock, outer, self.max_msg_bytes)
            else:
                send_frame(self.sock, msg, self.max_msg_bytes)

    def recv(self) -> Tuple[dict, bool]:
        outer = recv_frame(self.sock, self.max_msg_bytes)

        ok, why = verify_msg(self.secret, outer)
        if not ok:
            raise ValueError(f"auth_{why}")

        if outer.get("type") == "enc":
            if self.aead is None:
                raise ValueError("encryption_not_ready")
            inner = self.aead.decrypt_outer(outer)

            ok2, why2 = verify_msg(self.secret, inner)
            if not ok2:
                raise ValueError(f"inner_auth_{why2}")
            return inner, True

        return outer, False

    # -------- handshake helpers --------
    def start_encryption(self, *, purpose: str, initiator_label: bytes, responder_label: bytes) -> None:
        """
        Initiator sends start_encryption (plaintext control msg) and stores pending info.
        """
        if self.aead is not None:
            return
        if self.pending is not None:
            return

        initiator_nonce = os.urandom(16)
        initiator_prefix = os.urandom(4)
        self.pending = PendingHandshake(
            purpose=purpose,
            initiator_nonce=initiator_nonce,
            initiator_prefix=initiator_prefix,
            initiator_label=initiator_label,
            responder_label=responder_label,
        )
        msg = make_control(
            self.secret,
            "start_encryption",
            purpose=purpose,
            initiator_nonce=_b64e(initiator_nonce),
            initiator_prefix=_b64e(initiator_prefix),
            initiator_label=initiator_label.decode("ascii"),
            responder_label=responder_label.decode("ascii"),
        )
        self.send(msg, force_plain=True)

    def handle_start_encryption_as_responder(self, body: dict, *, my_label: bytes) -> None:
        """
        Responder receives start_encryption (plaintext control), sets AEAD immediately,
        replies with start_encryption_ack (plaintext control).
        """
        if self.aead is not None:
            # already encrypted; ignore
            return

        purpose = body.get("purpose")
        ini_nonce_b64 = body.get("initiator_nonce")
        ini_prefix_b64 = body.get("initiator_prefix")
        ini_label = body.get("initiator_label")
        rsp_label = body.get("responder_label")

        if not all(isinstance(x, str) for x in (purpose, ini_nonce_b64, ini_prefix_b64, ini_label, rsp_label)):
            raise ValueError("bad_start_encryption_fields")

        initiator_nonce = _b64d(ini_nonce_b64)
        initiator_prefix = _b64d(ini_prefix_b64)

        responder_nonce = os.urandom(16)
        responder_prefix = os.urandom(4)

        initiator_label_b = ini_label.encode("ascii")
        responder_label_b = rsp_label.encode("ascii")

        # Derive direction keys
        k_i2r, k_r2i = _derive_keys(
            self.secret,
            purpose.encode("utf-8"),
            initiator_nonce,
            responder_nonce,
            initiator_label_b,
            responder_label_b,
        )

        # Responder sends -> initiator, receives <- initiator
        self.aead = AEADState(
            send_key=k_r2i,
            recv_key=k_i2r,
            send_prefix=responder_prefix,
            recv_prefix=initiator_prefix,
        )

        ack = make_control(
            self.secret,
            "start_encryption_ack",
            purpose=purpose,
            initiator_nonce=ini_nonce_b64,
            responder_nonce=_b64e(responder_nonce),
            responder_prefix=_b64e(responder_prefix),
            initiator_label=ini_label,
            responder_label=rsp_label,
        )
        self.send(ack, force_plain=True)

    def handle_start_encryption_ack_as_initiator(self, body: dict) -> None:
        """
        Initiator receives ack and sets AEAD.
        """
        if self.aead is not None:
            self.pending = None
            return
        if self.pending is None:
            return

        purpose = body.get("purpose")
        ini_nonce_b64 = body.get("initiator_nonce")
        rsp_nonce_b64 = body.get("responder_nonce")
        rsp_prefix_b64 = body.get("responder_prefix")
        ini_label = body.get("initiator_label")
        rsp_label = body.get("responder_label")

        if not all(isinstance(x, str) for x in (purpose, ini_nonce_b64, rsp_nonce_b64, rsp_prefix_b64, ini_label, rsp_label)):
            raise ValueError("bad_start_encryption_ack_fields")

        if purpose != self.pending.purpose:
            raise ValueError("purpose_mismatch")

        initiator_nonce = _b64d(ini_nonce_b64)
        if initiator_nonce != self.pending.initiator_nonce:
            raise ValueError("initiator_nonce_mismatch")

        responder_nonce = _b64d(rsp_nonce_b64)
        responder_prefix = _b64d(rsp_prefix_b64)

        initiator_label_b = ini_label.encode("ascii")
        responder_label_b = rsp_label.encode("ascii")

        k_i2r, k_r2i = _derive_keys(
            self.secret,
            purpose.encode("utf-8"),
            initiator_nonce,
            responder_nonce,
            initiator_label_b,
            responder_label_b,
        )

        # Initiator sends -> responder, receives <- responder
        self.aead = AEADState(
            send_key=k_i2r,
            recv_key=k_r2i,
            send_prefix=self.pending.initiator_prefix,
            recv_prefix=responder_prefix,
        )
        self.pending = None
