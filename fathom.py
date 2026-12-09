#!/usr/bin/env python3
"""Encrypted 2-party TCP chat and file transfer client/server.

Usage:
  python securechat.py host <port> <password>
  python securechat.py join <host_ip_or_domain> <port> <password>

Commands (during an active session):
  /send <path>   Send a file in 64 KiB encrypted chunks with live progress
  /recv          Show ./received/ directory, recent transfers, and auto-accept status
  /quit          Send encrypted quit frame and close the connection cleanly

Security Notes:
  - CLI password exposure: Passing <password> on the command line exposes it in
    shell history (~/.bash_history, ~/.zsh_history) and process listings (`ps`).
    Use a single-use or throwaway session password and clear sensitive history if needed.
  - No forward secrecy: Keys are derived via PBKDF2-HMAC-SHA256 (200,000 iterations)
    from the shared password and per-session exchanged salts rather than ephemeral
    Diffie-Hellman (X25519). If the password is compromised later, past sessions
    can be decrypted if recorded.
  - Metadata still visible: TCP endpoints (IPs/ports), connection timing, frame
    counts, and approximate frame/file sizes are visible on the network even though
    payloads and filenames are encrypted inside AES-256-GCM frames.
  - Ephemeral state: Nothing is written to disk except explicitly received files
    saved under ./received/. Key buffers are best-effort zeroed on exit.

    Credits : M4N715 | SOUBHI-MARWANE
    X.com : @m4n715X
"""

from __future__ import annotations

import hmac
import os
import re
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import BinaryIO, Optional, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAX_FRAME_BYTES = 1024 * 1024  # 1 MiB
FILE_CHUNK_BYTES = 64 * 1024  # 64 KiB
SALT_BYTES = 16
NONCE_BYTES = 12
PBKDF2_ITERATIONS = 200_000
RECV_DIR = os.path.join(os.getcwd(), "received")

TAG_CHAT = b"C"
TAG_FILE = b"F"
TAG_EOF = b"E"
TAG_QUIT = b"Q"

VERIFY_HOST_PLAINTEXT = b"SECURECHAT_VERIFY_HOST_V1"
VERIFY_JOIN_PLAINTEXT = b"SECURECHAT_VERIFY_JOIN_V1"


def wipe_bytes(buf: Optional[bytearray]) -> None:
    """Best-effort overwrite of a mutable bytearray before releasing reference."""
    if buf is None or len(buf) == 0:
        return
    for i in range(len(buf)):
        buf[i] = 0
    rnd = os.urandom(len(buf))
    for i in range(len(buf)):
        buf[i] = rnd[i]
    for i in range(len(buf)):
        buf[i] = 0


def derive_key(password: str, combined_salt: bytes) -> bytearray:
    """Derive a 256-bit key using PBKDF2-HMAC-SHA256 with 200,000 iterations."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=combined_salt,
        iterations=PBKDF2_ITERATIONS,
    )
    raw = kdf.derive(password.encode("utf-8"))
    out = bytearray(raw)
    return out


def recv_exact(sock: socket.socket, n: int) -> bytes:
    """Read exactly n bytes from a socket or raise EOFError."""
    chunks = bytearray()
    while len(chunks) < n:
        part = sock.recv(n - len(chunks))
        if not part:
            raise EOFError("Peer closed connection.")
        chunks.extend(part)
    return bytes(chunks)


def send_raw_frame(sock: socket.socket, payload: bytes) -> None:
    """Send a 4-byte big-endian length-prefixed frame (max 1 MiB)."""
    if len(payload) > MAX_FRAME_BYTES:
        raise ValueError(f"Frame exceeds 1 MiB limit ({len(payload)} bytes).")
    header = struct.pack("!I", len(payload))
    sock.sendall(header + payload)


def recv_raw_frame(sock: socket.socket) -> bytes:
    """Receive a 4-byte big-endian length-prefixed frame (max 1 MiB)."""
    raw_len = recv_exact(sock, 4)
    (length,) = struct.unpack("!I", raw_len)
    if length == 0 or length > MAX_FRAME_BYTES:
        raise ValueError(f"Invalid frame length: {length}")
    return recv_exact(sock, length)


def encrypt_frame(key_bytes: bytearray, plaintext: bytes) -> bytes:
    """Encrypt plaintext with AES-256-GCM using a fresh 12-byte random nonce."""
    if len(plaintext) + NONCE_BYTES + 16 > MAX_FRAME_BYTES:
        raise ValueError("Plaintext frame too large for 1 MiB wire limit.")
    nonce = os.urandom(NONCE_BYTES)
    aesgcm = AESGCM(bytes(key_bytes))
    ct = aesgcm.encrypt(nonce, plaintext, None)
    return nonce + ct


def decrypt_frame(key_bytes: bytearray, wire_blob: bytes) -> bytes:
    """Decrypt nonce + AES-256-GCM ciphertext and verify authentication tag."""
    if len(wire_blob) < NONCE_BYTES + 16:
        raise ValueError("Encrypted frame is truncated.")
    nonce = wire_blob[:NONCE_BYTES]
    ct = wire_blob[NONCE_BYTES:]
    aesgcm = AESGCM(bytes(key_bytes))
    return aesgcm.decrypt(nonce, ct, None)


def sanitize_filename(raw_name: str) -> str:
    """Sanitize a filename to a safe basename inside ./received/."""
    base = os.path.basename(raw_name.replace("\\", "/"))
    base = base.replace("\x00", "")
    base = re.sub(r'[<>:"|?*]', "_", base).strip(" .")
    return base or "transfer.bin"


def allocate_collision_safe_path(directory: str, filename: str) -> str:
    """Return path in directory, auto-renaming to _1, _2, ... on collision."""
    os.makedirs(directory, exist_ok=True)
    safe_name = sanitize_filename(filename)
    candidate = os.path.join(directory, safe_name)
    if not os.path.exists(candidate):
        return candidate

    stem, ext = os.path.splitext(safe_name)
    counter = 1
    while True:
        numbered = f"{stem}_{counter}{ext}"
        candidate = os.path.join(directory, numbered)
        if not os.path.exists(candidate):
            return candidate
        counter += 1


def format_rate(bytes_per_sec: float) -> str:
    if bytes_per_sec >= 1024 * 1024:
        return f"{bytes_per_sec / (1024 * 1024):.2f} MiB/s"
    if bytes_per_sec >= 1024:
        return f"{bytes_per_sec / 1024:.1f} KiB/s"
    return f"{bytes_per_sec:.0f} B/s"


@dataclass
class IncomingTransfer:
    filename: str
    total_size: int
    final_path: str
    temp_path: str
    fp: BinaryIO
    received_bytes: int = 0
    start_time: float = field(default_factory=time.monotonic)
    last_print_time: float = 0.0

    def cleanup_partial(self) -> None:
        try:
            self.fp.close()
        except Exception:
            pass
        try:
            if os.path.exists(self.temp_path):
                os.remove(self.temp_path)
        except Exception:
            pass


class SecureChatSession:
    def __init__(self, sock: socket.socket, role: str, key: bytearray, salt_buf: bytearray) -> None:
        self.sock = sock
        self.role = role  # "host" or "join"
        self.key = key
        self.salt_buf = salt_buf
        self.send_lock = threading.Lock()
        self.stop_event = threading.Event()
        self.incoming: Optional[IncomingTransfer] = None
        self.received_history: list[str] = []
        self.history_lock = threading.Lock()

    def send_encrypted(self, plaintext: bytes) -> None:
        with self.send_lock:
            blob = encrypt_frame(self.key, plaintext)
            send_raw_frame(self.sock, blob)

    def send_chat(self, text: str) -> None:
        self.send_encrypted(TAG_CHAT + text.encode("utf-8"))

    def send_quit(self) -> None:
        try:
            self.send_encrypted(TAG_QUIT)
        except Exception:
            pass

    def send_file(self, filepath: str) -> None:
        expanded = os.path.expanduser(filepath)
        if not os.path.isfile(expanded):
            print(f"[!] File not found: {expanded}", flush=True)
            return

        file_size = os.path.getsize(expanded)
        safe_name = sanitize_filename(os.path.basename(expanded))
        name_bytes = safe_name.encode("utf-8")
        # File header: b"F" + uint64 size + b":" + filename
        header_frame = TAG_FILE + struct.pack("!Q", file_size) + b":" + name_bytes

        print(f"[>] Sending '{safe_name}' ({file_size} bytes)...", flush=True)
        sent_bytes = 0
        start = time.monotonic()
        last_report = 0.0

        try:
            self.send_encrypted(header_frame)
            with open(expanded, "rb") as fp:
                while sent_bytes < file_size:
                    if self.stop_event.is_set():
                        raise RuntimeError("Session closed during file transfer.")
                    chunk = fp.read(FILE_CHUNK_BYTES)
                    if not chunk:
                        break
                    self.send_encrypted(TAG_FILE + chunk)
                    sent_bytes += len(chunk)

                    now = time.monotonic()
                    if now - last_report >= 0.15 or sent_bytes == file_size:
                        elapsed = max(now - start, 1e-6)
                        pct = (sent_bytes / file_size * 100.0) if file_size > 0 else 100.0
                        rate = format_rate(sent_bytes / elapsed)
                        print(
                            f"\r[>] Upload '{safe_name}': {pct:6.2f}% ({sent_bytes}/{file_size} B) @ {rate}",
                            end="",
                            flush=True,
                        )
                        last_report = now

            self.send_encrypted(TAG_EOF)
            elapsed = max(time.monotonic() - start, 1e-6)
            print(
                f"\n[+] Sent '{safe_name}' ({sent_bytes} bytes) in {elapsed:.2f}s ({format_rate(sent_bytes / elapsed)})",
                flush=True,
            )
        except Exception as exc:
            print(f"\n[!] Failed to send '{safe_name}': {exc}", flush=True)

    def _parse_file_header(self, payload_after_tag: bytes) -> Tuple[int, str]:
        # payload_after_tag = uint64 size (8 bytes) + b":" + filename_bytes
        if len(payload_after_tag) < 9:
            raise ValueError("Malformed file header frame.")
        (file_size,) = struct.unpack("!Q", payload_after_tag[:8])
        if payload_after_tag[8:9] != b":":
            raise ValueError("Missing ':' separator in file header.")
        raw_name = payload_after_tag[9:].decode("utf-8", errors="replace")
        return file_size, sanitize_filename(raw_name)

    def _handle_file_frame(self, payload_after_tag: bytes) -> None:
        if self.incoming is None:
            file_size, safe_name = self._parse_file_header(payload_after_tag)
            final_path = allocate_collision_safe_path(RECV_DIR, safe_name)
            temp_path = final_path + ".part"
            if os.path.exists(temp_path):
                os.remove(temp_path)
            fp = open(temp_path, "wb")
            self.incoming = IncomingTransfer(
                filename=os.path.basename(final_path),
                total_size=file_size,
                final_path=final_path,
                temp_path=temp_path,
                fp=fp,
            )
            print(
                f"\n[<] Receiving '{self.incoming.filename}' ({file_size} bytes) -> {final_path}",
                flush=True,
            )
            if file_size == 0:
                self._finalize_incoming()
        else:
            inc = self.incoming
            remaining = inc.total_size - inc.received_bytes
            chunk = payload_after_tag[:remaining]
            inc.fp.write(chunk)
            inc.received_bytes += len(chunk)

            now = time.monotonic()
            if now - inc.last_print_time >= 0.15 or inc.received_bytes >= inc.total_size:
                elapsed = max(now - inc.start_time, 1e-6)
                pct = (inc.received_bytes / inc.total_size * 100.0) if inc.total_size > 0 else 100.0
                rate = format_rate(inc.received_bytes / elapsed)
                print(
                    f"\r[<] Download '{inc.filename}': {pct:6.2f}% ({inc.received_bytes}/{inc.total_size} B) @ {rate}",
                    end="",
                    flush=True,
                )
                inc.last_print_time = now

    def _finalize_incoming(self) -> None:
        inc = self.incoming
        if inc is None:
            return
        self.incoming = None
        try:
            inc.fp.flush()
            inc.fp.close()
            if inc.received_bytes != inc.total_size:
                raise IOError(f"Size mismatch: expected {inc.total_size}, got {inc.received_bytes}")
            os.replace(inc.temp_path, inc.final_path)
            elapsed = max(time.monotonic() - inc.start_time, 1e-6)
            with self.history_lock:
                self.received_history.append(inc.final_path)
            print(
                f"\n[+] Saved '{inc.final_path}' ({inc.received_bytes} bytes) @ {format_rate(inc.received_bytes / elapsed)}",
                flush=True,
            )
        except Exception as exc:
            inc.cleanup_partial()
            print(f"\n[!] Incomplete transfer for '{inc.filename}' discarded: {exc}", flush=True)

    def receiver_loop(self) -> None:
        try:
            while not self.stop_event.is_set():
                wire_blob = recv_raw_frame(self.sock)
                plain = decrypt_frame(self.key, wire_blob)
                if not plain:
                    raise ValueError("Empty decrypted frame.")
                tag = plain[:1]
                body = plain[1:]

                if tag == TAG_CHAT:
                    msg = body.decode("utf-8", errors="replace")
                    print(f"\n[Peer] {msg}", flush=True)
                elif tag == TAG_FILE:
                    self._handle_file_frame(body)
                elif tag == TAG_EOF:
                    self._finalize_incoming()
                elif tag == TAG_QUIT:
                    print("\n[*] Peer ended the session (/quit).", flush=True)
                    self.stop_event.set()
                    break
                else:
                    raise ValueError(f"Unknown frame tag: {tag!r}")
        except InvalidTag:
            print("\n[!] Decryption/authentication failed (wrong password or corrupted frame).", flush=True)
            self.stop_event.set()
        except EOFError:
            if not self.stop_event.is_set():
                print("\n[*] Peer disconnected.", flush=True)
            self.stop_event.set()
        except Exception as exc:
            if not self.stop_event.is_set():
                print(f"\n[!] Receiver error: {exc}", flush=True)
            self.stop_event.set()
        finally:
            if self.incoming is not None:
                self.incoming.cleanup_partial()
                self.incoming = None

    def show_recv_status(self) -> None:
        os.makedirs(RECV_DIR, exist_ok=True)
        with self.history_lock:
            recent = list(self.received_history)
        print(f"[*] Receive folder: {RECV_DIR} (auto-accept active)", flush=True)
        if self.incoming is not None:
            print(
                f"[*] Active transfer: {self.incoming.filename} ({self.incoming.received_bytes}/{self.incoming.total_size} bytes)",
                flush=True,
            )
        if recent:
            print("[*] Received this session:", flush=True)
            for item in recent[-10:]:
                print(f"    - {item}", flush=True)
        else:
            print("[*] No files received yet in this session.", flush=True)

    def sender_loop(self) -> None:
        print("[*] Ready. Type messages or use /send <path>, /recv, /quit.", flush=True)
        try:
            while not self.stop_event.is_set():
                line = sys.stdin.readline()
                if line == "":
                    self.stop_event.set()
                    self.send_quit()
                    break
                text = line.rstrip("\r\n")
                if not text:
                    continue

                if text == "/quit":
                    self.send_quit()
                    self.stop_event.set()
                    break
                if text == "/recv":
                    self.show_recv_status()
                    continue
                if text.startswith("/send"):
                    parts = text.split(maxsplit=1)
                    if len(parts) < 2 or not parts[1].strip():
                        print("[!] Usage: /send <path>", flush=True)
                        continue
                    self.send_file(parts[1].strip())
                    continue

                self.send_chat(text)
        except KeyboardInterrupt:
            self.send_quit()
            self.stop_event.set()
        except Exception as exc:
            if not self.stop_event.is_set():
                print(f"[!] Send error: {exc}", flush=True)
            self.stop_event.set()

    def close(self) -> None:
        self.stop_event.set()
        if self.incoming is not None:
            self.incoming.cleanup_partial()
            self.incoming = None
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass
        wipe_bytes(self.key)
        wipe_bytes(self.salt_buf)
        print("[*] Session closed and key material wiped.", flush=True)


def perform_handshake(sock: socket.socket, role: str, password: str) -> Tuple[bytearray, bytearray]:
    """Exchange salts, derive shared key, and verify password via encrypted tokens."""
    if role == "host":
        host_salt = os.urandom(SALT_BYTES)
        send_raw_frame(sock, host_salt)
        join_salt = recv_raw_frame(sock)
        if len(join_salt) != SALT_BYTES:
            raise ValueError("Invalid client salt length.")
    elif role == "join":
        host_salt = recv_raw_frame(sock)
        if len(host_salt) != SALT_BYTES:
            raise ValueError("Invalid host salt length.")
        join_salt = os.urandom(SALT_BYTES)
        send_raw_frame(sock, join_salt)
    else:
        raise ValueError(f"Unknown role: {role}")

    combined_salt = bytearray(host_salt + join_salt)
    key = derive_key(password, bytes(combined_salt))

    try:
        if role == "host":
            send_raw_frame(sock, encrypt_frame(key, VERIFY_HOST_PLAINTEXT))
            peer_tok = decrypt_frame(key, recv_raw_frame(sock))
            if not hmac.compare_digest(peer_tok, VERIFY_JOIN_PLAINTEXT):
                raise PermissionError("Peer verification failed (wrong password).")
        else:
            peer_tok = decrypt_frame(key, recv_raw_frame(sock))
            if not hmac.compare_digest(peer_tok, VERIFY_HOST_PLAINTEXT):
                raise PermissionError("Host verification failed (wrong password).")
            send_raw_frame(sock, encrypt_frame(key, VERIFY_JOIN_PLAINTEXT))
    except InvalidTag as exc:
        wipe_bytes(key)
        wipe_bytes(combined_salt)
        raise PermissionError("Authentication failed (wrong password).") from exc
    except Exception:
        wipe_bytes(key)
        wipe_bytes(combined_salt)
        raise

    return key, combined_salt


def run_host(port: int, password: str) -> int:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("0.0.0.0", port))
    listener.listen(1)
    print(f"[*] Listening on 0.0.0.0:{port} (waiting for 1 peer)...", flush=True)

    conn, addr = listener.accept()
    listener.close()
    print(f"[*] Connected by {addr[0]}:{addr[1]}. Performing encrypted handshake...", flush=True)

    key, salt_buf = perform_handshake(conn, "host", password)
    session = SecureChatSession(conn, "host", key, salt_buf)
    rx = threading.Thread(target=session.receiver_loop, name="receiver", daemon=True)
    rx.start()
    session.sender_loop()
    rx.join(timeout=2.0)
    session.close()
    return 0


def run_join(host: str, port: int, password: str) -> int:
    conn = socket.create_connection((host, port), timeout=15.0)
    conn.settimeout(None)
    print(f"[*] Connected to {host}:{port}. Performing encrypted handshake...", flush=True)

    key, salt_buf = perform_handshake(conn, "join", password)
    session = SecureChatSession(conn, "join", key, salt_buf)
    rx = threading.Thread(target=session.receiver_loop, name="receiver", daemon=True)
    rx.start()
    session.sender_loop()
    rx.join(timeout=2.0)
    session.close()
    return 0


def parse_args(argv: list[str]) -> Tuple[str, Optional[str], int, str]:
    if len(argv) == 4 and argv[1] == "host":
        port = int(argv[2])
        if not (1 <= port <= 65535):
            raise ValueError("Port must be between 1 and 65535.")
        password = argv[3]
        if not password:
            raise ValueError("Password must not be empty.")
        return "host", None, port, password

    if len(argv) == 5 and argv[1] == "join":
        target = argv[2]
        port = int(argv[3])
        if not (1 <= port <= 65535):
            raise ValueError("Port must be between 1 and 65535.")
        password = argv[4]
        if not password:
            raise ValueError("Password must not be empty.")
        return "join", target, port, password

    raise ValueError(
        "Usage:\n"
        "  python securechat.py host <port> <password>\n"
        "  python securechat.py join <host_ip_or_domain> <port> <password>"
    )


def main() -> int:
    print(
        "[!] WARNING: CLI passwords appear in shell history and `ps` output. "
        "Use a disposable session password and avoid sensitive credentials.",
        flush=True,
    )
    try:
        mode, target, port, password = parse_args(sys.argv)
    except ValueError as exc:
        print(f"[!] {exc}", file=sys.stderr, flush=True)
        return 2

    try:
        if mode == "host":
            return run_host(port, password)
        assert target is not None
        return run_join(target, port, password)
    except PermissionError as exc:
        print(f"[!] Auth error: {exc}", file=sys.stderr, flush=True)
        return 1
    except Exception as exc:
        print(f"[!] Fatal error: {exc}", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())