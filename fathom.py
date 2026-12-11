#!/usr/bin/env python3
"""Encrypted 2-party TCP chat, file/folder transfer, and pipe tool.

Usage:
  python fathom.py host <port> <password> [--pipe]
  python fathom.py join <host_ip_or_domain> <port> <password> [--pipe]

Pipe Mode (--pipe):
  - Routes status/progress/prompts to stderr so stdout carries only piped stream output.
  - Reads stdin lines/chunks when piped, or streams received pipe frames (TAG_PIPE) to stdout
    with zero temporary files on disk.

Commands (interactive session):
  /send <path>   Offer a file or folder (streamed as .tar.gz) in 64 KiB encrypted chunks
  /recv          Show ./received/ path, pending/active transfer status, and received files
  /help          Print the command sheet
  /wipe          Abort transfers, remove partial files, wipe key material, and exit immediately
  /quit          Send encrypted quit frame and close the session cleanly

Interface:
  - Rich renders the banner, chat gutter, transfer bars, and command sheet.
  - Typed lines are not printed twice: the terminal echo is cleared and the line is drawn
    once, in chat format.
  - A single muted line says "peer is typing" while the peer writes, and a short tone plays
    when their message arrives.
  - The session digest is SHA-256 of the derived key, short form. Compare it with your peer
    out of band to confirm that both sides hold the same key.
  - Animations run only on a real terminal; piped stderr stays plain text.

Security Notes:
  - CLI password exposure: Passing <password> on the command line exposes it in
    shell history and process listings (`ps`). Use a disposable session password.
  - No forward secrecy: Keys are derived via PBKDF2-HMAC-SHA256 (200,000 iterations)
    from the shared password and exchanged salts rather than ephemeral key exchange.
  - Metadata still visible: IPs, ports, connection timing, frame counts, and approximate
    frame/transfer sizes remain visible on the network.
  - Ephemeral state: Nothing is written to disk except accepted received files/archives
    under ./received/ (unless --pipe streams directly to stdout). Key buffers are zeroed
    on exit or /wipe.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import os
import re
import socket
import struct
import sys
import tarfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    DownloadColumn,
    Progress,
    ProgressColumn,
    TaskID,
    TextColumn,
    TimeRemainingColumn,
    TransferSpeedColumn,
)
from rich.table import Table
from rich.text import Text
from rich.theme import Theme

TYPING_TTL = 3.0  # seconds the typing hint stays after the last ping
TYPING_PING_SECONDS = 1.2  # shortest gap between two typing pings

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
TAG_OFFER = b"O"  # Sender -> Receiver: offer metadata before streaming file/folder
TAG_ACCEPT = b"A"  # Receiver -> Sender: b"1" (accept) or b"0" (reject)
TAG_PIPE = b"P"  # Zero-temp-file streamed pipe data (stdout on receiver)
TAG_MSG = b"M"  # Legacy: uint64 message id + UTF-8 text (old builds only, read-only)
TAG_SEEN = b"S"  # Legacy: old seen receipt, ignored
TAG_TYPING = b"T"  # Peer is writing; receiver shows a hint for a few seconds

VERIFY_HOST_PLAINTEXT = b"FATHOM_VERIFY_HOST_V1"
VERIFY_JOIN_PLAINTEXT = b"FATHOM_VERIFY_JOIN_V1"

# ---------------------------------------------------------------------------
# Interface
# ---------------------------------------------------------------------------

THEME = Theme(
    {
        "accent": "#38BDF8",
        "mint": "#34D399",
        "warn": "#FBBF24",
        "err": "#F87171",
        "ink": "#DCE9F5",
        "muted": "#7C93AB",
        "faint": "#3E566E",
        "bar.empty": "#22384D",
        "key": "#A5B4FC",
    }
)

console = Console(stderr=True, theme=THEME, highlight=False, soft_wrap=False)
_quiet = False  # pipe mode: no banner, no cards, plain stderr lines
_PROGRESS: Progress | None = None

# Output state: every drawn block holds _IO, and the typing hint is one line above the
# prompt that is erased before any other block is printed.
_IO = threading.RLock()
_TYPING_SHOWN = False

BANNER = [
    r"  ███████╗ █████╗ ████████╗██╗  ██╗ ██████╗ ███╗   ███╗",
    r"  ██╔════╝██╔══██╗╚══██╔══╝██║  ██║██╔═══██╗████╗ ████║",
    r"  █████╗  ███████║   ██║   ███████║██║   ██║██╔████╔██║",
    r"  ██╔══╝  ██╔══██║   ██║   ██╔══██║██║   ██║██║╚██╔╝██║",
    r"  ██║     ██║  ██║   ██║   ██║  ██║╚██████╔╝██║ ╚═╝ ██║",
    r"  ╚═╝     ╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═╝ ╚═════╝ ╚═╝     ╚═╝",
]

PREFIX_STYLE = {
    "[*]": ("mint", "·"),
    "[+]": ("mint", "✓"),
    "[!]": ("err", "✕"),
    "[?]": ("warn", "?"),
    "[>]": ("accent", "→"),
    "[<]": ("accent", "←"),
}


def _mix(c1: tuple[int, int, int], c2: tuple[int, int, int], t: float) -> str:
    r, g, b = (round(a + (b - a) * t) for a, b in zip(c1, c2, strict=True))
    return f"#{r:02X}{g:02X}{b:02X}"


CYAN = (0x38, 0xBD, 0xF8)
MINT = (0x34, 0xD3, 0x99)


def format_bytes(n: float) -> str:
    n = float(n)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if abs(n) < 1024 or unit == "GiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GiB"


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _clear_typing() -> None:
    """Erase the typing hint if it is on screen, so the next block starts clean."""
    global _TYPING_SHOWN
    if not _TYPING_SHOWN:
        return
    _TYPING_SHOWN = False
    sys.stderr.write("\x1b[1A\r\x1b[2K")
    sys.stderr.flush()


def _notice_mark() -> None:
    """Call before printing a block that is not a chat line."""
    with _IO:
        _clear_typing()


def _stdin_has_key() -> bool:
    """True when a key waits in the console input queue (Windows; does not consume it)."""
    if os.name != "nt":
        return False
    try:
        import msvcrt  # noqa: PLC0415 - Windows only

        return bool(msvcrt.kbhit())
    except Exception:
        return False


def set_typing(active: bool) -> None:
    """Show or hide the one-line peer typing hint in place."""
    global _TYPING_SHOWN
    if _quiet or not console.is_terminal:
        return
    with _IO:
        if not active:
            _clear_typing()
            return
        if _TYPING_SHOWN or _PROGRESS is not None:
            return
        line = Text("  · ", style="faint")
        line.append("peer", style="accent")
        line.append(" is typing", style="muted")
        console.print(line)
        _TYPING_SHOWN = True


WINDOWS_SOUNDS = {
    "offer": "Windows Pop-up Blocked.wav",
    "accept": "Windows Notify System Generic.wav",
    "decline": "Windows Critical Stop.wav",
}

MAC_SOUNDS = {
    "offer": "Glass.aiff",
    "accept": "Hero.aiff",
    "decline": "Basso.aiff",
}


def play_notification(kind: str = "offer") -> None:
    """Play a background sound for an event: offer, accept or decline."""
    if _quiet:
        return

    def bell() -> None:
        try:
            sys.stderr.write("\a")
            sys.stderr.flush()
        except Exception:
            pass

    if sys.platform.startswith("win"):
        try:
            import winsound

            root = os.environ.get("SYSTEMROOT") or os.environ.get("WINDIR") or "C:\\Windows"
            name = WINDOWS_SOUNDS.get(kind, WINDOWS_SOUNDS["offer"])
            sound = os.path.join(root, "Media", name)
            winsound.PlaySound(sound, winsound.SND_FILENAME | winsound.SND_ASYNC)
            return
        except Exception:
            bell()
            return

    import shutil
    import subprocess

    if sys.platform == "darwin":
        name = MAC_SOUNDS.get(kind, MAC_SOUNDS["offer"])
        commands = [["afplay", os.path.join("/System/Library/Sounds", name)]]
    elif sys.platform.startswith("linux"):
        clip = "/usr/share/sounds/freedesktop/stereo/bell.oga"
        commands = [["paplay", clip], ["pw-play", clip], ["aplay", clip]]
    else:
        bell()
        return

    for command in commands:
        if shutil.which(command[0]) is None:
            continue
        try:
            subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return
        except Exception:
            continue
    bell()


def _clear_echoed_input(text: str) -> None:
    """Erase the terminal echo of the submitted line, so it is not shown twice."""
    if _quiet or not console.is_terminal or not text:
        return
    width = max(20, console.width)
    rows = len(text) // width + 1
    sys.stderr.write(f"\x1b[{rows}A" + "\r\x1b[2K\x1b[1B" * rows)
    sys.stderr.flush()


def render_banner() -> None:
    if _quiet:
        return
    animate = console.is_terminal
    for i, row in enumerate(BANNER):
        color = _mix(CYAN, MINT, i / max(len(BANNER) - 1, 1))
        console.print(Text(row, style=color))
        if animate:
            time.sleep(0.03)
    if not animate:
        return
    console.print()
    line = Text("  AES-256-GCM", style="muted")
    line.append("  ·  ", style="faint")
    line.append("PBKDF2-SHA256 200k", style="muted")
    line.append("  ·  ", style="faint")
    line.append("zero chat on disk", style="muted")
    line.append("  ·  ", style="faint")
    line.append("v1.1", style="faint")
    console.print(line)
    console.print()


def log_err(msg: str) -> None:
    """Status/diagnostic output on stderr so stdout stays clean in pipe mode."""
    if _quiet:
        print(msg, file=sys.stderr, flush=True)
        return
    _notice_mark()
    leading_break = msg.startswith("\n")
    text = msg.lstrip("\n")
    prefix = text[:3]
    style, glyph = PREFIX_STYLE.get(prefix, ("ink", "·"))
    body = text[3:].strip() if prefix in PREFIX_STYLE else text.strip()
    if leading_break:
        console.print()
    console.print(
        Text.assemble((f"{glyph} ", style), (body, "ink" if style in ("mint", "ink") else style))
    )


def render_chat(role: str, message: str) -> None:
    """One chat block: time, role, gutter, text."""
    if _quiet:
        log_err(f"[Peer] {message}" if role == "peer" else f"[you] {message}")
        return
    stamp = time.strftime("%H:%M")
    accent = "accent" if role == "peer" else "mint"
    lines = message.splitlines() or [""]
    with _IO:
        _clear_typing()
        for i, line in enumerate(lines):
            head = Text()
            head.append(f"  {stamp} " if i == 0 else " " * 7, style="faint")
            head.append(f"{role:<5}", style=accent)
            head.append("▏", style=accent)
            head.append(" ")
            head.append(line, style="ink")
            console.print(head)


def render_offer(name: str, size: int, kind: str) -> None:
    if _quiet:
        log_err(
            f"\n[?] Incoming {kind} '{name}' (~{size} bytes). Type 'y' to accept or 'n' to reject:"
        )
        return
    _notice_mark()
    body = Table.grid(padding=(0, 2))
    body.add_column(style="muted", justify="right")
    body.add_column(style="ink")
    body.add_row("kind", kind)
    body.add_row("size", format_bytes(size))
    body.add_row("save", os.path.join("received", name))
    console.print()
    console.print(
        Panel(
            body,
            title=Text(f" incoming · {name}", style="warn"),
            title_align="left",
            border_style="warn",
            padding=(0, 1),
            expand=False,
        )
    )
    console.print(Text("  y accept      n reject", style="muted"))
    console.print()


def render_connect(role: str, peer: str, digest: str) -> None:
    if _quiet:
        log_err(f"[+] Session established ({role}). Key digest {digest}. Inbox {RECV_DIR}")
        return
    _notice_mark()
    line = Text("  ")
    line.append("● ", style="mint")
    line.append(role, style="ink")
    line.append("  ", style="")
    line.append(peer, style="muted")
    line.append("   key ", style="faint")
    line.append(digest, style="key")
    console.print()
    console.print(line)
    console.print(_command_hint())
    console.print()


def _command_hint() -> Text:
    line = Text("  ")
    line.append("● ", style="mint")
    line.append("ready", style="mint")
    for cmd, desc in (
        ("/send", "path"),
        ("/recv", "inbox"),
        ("/help", "commands"),
        ("/wipe", "panic"),
        ("/quit", "exit"),
    ):
        line.append("   ")
        line.append(cmd, style="accent")
        line.append(" ", style="")
        line.append(desc, style="muted")
    return line


def render_commands() -> None:
    if _quiet:
        log_err("[*] Commands: /send <path>, /recv, /help, /wipe, /quit")
        return
    _notice_mark()
    table = Table(box=None, padding=(0, 2), show_header=False, expand=False)
    table.add_column(style="accent", no_wrap=True)
    table.add_column(style="muted", no_wrap=True)
    table.add_column(style="ink")
    rows = [
        ("/send <path>", "file or folder", "stream to peer in 64 KiB encrypted chunks"),
        ("/recv", "inbox", "show transfer state and files saved this session"),
        ("/help", "sheet", "print this command sheet"),
        ("/wipe", "panic", "abort transfers, shred keys, exit immediately"),
        ("/quit", "exit", "send encrypted quit frame and close cleanly"),
        ("y / n", "offer", "accept or reject an incoming transfer"),
    ]
    for cmd, tag, desc in rows:
        table.add_row(cmd, tag, desc)
    console.print()
    console.print(
        Panel(
            table,
            title=Text(" command sheet ", style="accent"),
            title_align="left",
            border_style="faint",
            padding=(0, 1),
            expand=False,
        )
    )
    console.print()


def render_recv_status(
    path: str,
    pending: PendingOffer | None,
    incoming: IncomingTransfer | None,
    history: list[str],
) -> None:
    if _quiet:
        log_err(f"[*] Receive folder: {path}")
        if pending is not None:
            log_err(f"[*] Pending offer: '{pending.filename}' (~{pending.total_size} B) [y/n]")
        if incoming is not None:
            log_err(
                f"[*] Active transfer: {incoming.filename} ({incoming.received_bytes} B received)"
            )
        if history:
            log_err("[*] Received this session:")
            for item in history[-10:]:
                log_err(f"    - {item}")
        else:
            log_err("[*] No files received yet in this session.")
        return

    table = Table(box=None, padding=(0, 2), show_header=False, expand=False)
    table.add_column(style="muted", no_wrap=True)
    table.add_column(style="ink")
    table.add_row("inbox", Text(path, style="accent"))
    if pending is not None:
        table.add_row(
            "offer",
            Text(
                f"{pending.filename} · {format_bytes(pending.total_size)} · type y or n",
                style="warn",
            ),
        )
    if incoming is not None:
        pct = 0.0
        if incoming.total_size > 0:
            pct = min(incoming.received_bytes / incoming.total_size * 100.0, 100.0)
        table.add_row(
            "active",
            Text(f"{incoming.filename} · {pct:.1f}% · {format_bytes(incoming.received_bytes)}"),
        )
    if history:
        table.add_row("saved", Text("\n".join(history[-8:]), style="ink"))
    else:
        table.add_row("saved", Text("nothing this session", style="muted"))
    _notice_mark()
    console.print()
    console.print(
        Panel(
            table,
            title=Text(" inbox ", style="accent"),
            title_align="left",
            border_style="faint",
            padding=(0, 1),
            expand=False,
        )
    )
    console.print()


def render_end(reason: str) -> None:
    if _quiet:
        log_err(f"[*] {reason}")
        return
    _notice_mark()
    console.print()
    console.print(
        Text.assemble(
            ("  ■ ", "faint"), ("session closed", "muted"), ("   ", ""), (reason, "faint")
        )
    )


# --- progress -------------------------------------------------------------


class BlockBar(ProgressColumn):
    """Block glyph bar with a cyan to mint gradient and a bright head cell."""

    def render(self, task) -> Text:
        width = max(10, min(38, console.width - 62))
        bar = Text()
        if task.total is None:
            pos = int(time.monotonic() * 14) % (width + 10) - 5
            for i in range(width):
                near = pos <= i <= pos + 5
                bar.append(
                    "█" if near else "░", style=_mix(CYAN, MINT, 0.55) if near else "bar.empty"
                )
            return bar
        pct = 0.0 if not task.total else min(task.completed / task.total, 1.0)
        filled = int(round(pct * width))
        for i in range(width):
            if i < filled:
                style = "#EAF6FF" if i == filled - 1 else _mix(CYAN, MINT, i / width)
                bar.append("█", style=style)
            else:
                bar.append("░", style="bar.empty")
        return bar


def _console_progress() -> Progress | None:
    if _quiet or not console.is_terminal:
        return None
    return Progress(
        TextColumn("{task.description}", style="accent"),
        TextColumn(" "),
        BlockBar(),
        TextColumn(" {task.percentage:>5.1f}%", style="muted"),
        TextColumn("  "),
        DownloadColumn(),
        TextColumn(" "),
        TransferSpeedColumn(),
        TextColumn(" "),
        TimeRemainingColumn(),
        console=console,
        transient=True,
        auto_refresh=True,
        refresh_per_second=12,
    )


def ensure_progress() -> Progress | None:
    global _PROGRESS
    if _PROGRESS is None:
        _PROGRESS = _console_progress()
        if _PROGRESS is not None:
            _PROGRESS.start()
    return _PROGRESS


def release_progress() -> None:
    """Stop the live region once no transfer task is left."""
    global _PROGRESS
    if _PROGRESS is not None and not _PROGRESS.tasks:
        _PROGRESS.stop()
        _PROGRESS = None


def stop_progress() -> None:
    global _PROGRESS
    if _PROGRESS is not None:
        _PROGRESS.stop()
        _PROGRESS = None


class Transfer:
    """Live transfer row, with a plain stderr fallback when color is unavailable."""

    def __init__(self, label: str, total: int, direction: str = "↑ send") -> None:
        self.label = label
        self.total = total
        self.direction = direction
        self.done_bytes = 0
        self.start = time.monotonic()
        self.last_report = 0.0
        self.task: TaskID | None = None
        progress = ensure_progress()
        if progress is not None:
            self.task = progress.add_task(
                f"{direction}  {_clip(label, 24)}", total=total if total > 0 else None
            )

    def update(self, count: int = 0, done: int | None = None) -> None:
        if done is not None:
            self.done_bytes = done
        else:
            self.done_bytes += count
        progress = _PROGRESS
        if self.task is not None and progress is not None:
            progress.update(self.task, completed=self.done_bytes)
            return
        now = time.monotonic()
        if now - self.last_report >= 1.5:
            self.last_report = now
            elapsed = max(now - self.start, 1e-6)
            rate = format_rate(self.done_bytes / elapsed)
            log_err(f"[>] {self.label}: {format_bytes(self.done_bytes)} @ {rate}")

    def finish(self) -> None:
        progress = _PROGRESS
        if self.task is not None and progress is not None:
            progress.update(self.task, completed=self.total if self.total > 0 else self.done_bytes)
            if console.is_terminal:
                time.sleep(0.2)  # hold the finished bar for one visible frame
            progress.remove_task(self.task)
            self.task = None
        release_progress()


# ---------------------------------------------------------------------------
# Wire format
# ---------------------------------------------------------------------------


def wipe_bytes(buf: bytearray | None) -> None:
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
    return bytearray(raw)


def session_digest(key: bytes) -> str:
    """Short public fingerprint of the shared key, for out-of-band comparison."""
    head = hashlib.sha256(key).hexdigest().upper()[:16]
    return " ".join(head[i : i + 4] for i in range(0, 16, 4))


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
    """Sanitize a filename to a safe basename."""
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


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fp:
        for block in iter(lambda: fp.read(FILE_CHUNK_BYTES), b""):
            h.update(block)
    return h.hexdigest()


class TarGzStreamReader:
    """Stream a directory as a .tar.gz archive in chunks without temp files."""

    def __init__(self, dir_path: str) -> None:
        self._dir_path = os.path.abspath(dir_path)
        self._buf = io.BytesIO()
        self._tar = tarfile.open(fileobj=self._buf, mode="w:gz")
        self._walker = os.walk(self._dir_path)
        self._root_name = sanitize_filename(os.path.basename(self._dir_path)) or "folder"
        self._done_walk = False
        self._closed = False
        self._total_bytes = self._estimate_size()

    def _estimate_size(self) -> int:
        total = 0
        for root, _, files in os.walk(self._dir_path):
            for fname in files:
                fpath = os.path.join(root, fname)
                try:
                    if os.path.isfile(fpath):
                        total += os.path.getsize(fpath)
                except OSError:
                    pass
        return total

    @property
    def estimated_size(self) -> int:
        return self._total_bytes

    def _fill_buffer(self, min_bytes: int) -> None:
        while not self._done_walk and self._buf.tell() < min_bytes:
            try:
                root, dirs, files = next(self._walker)
                rel_root = os.path.relpath(root, self._dir_path)
                arc_dir = (
                    self._root_name
                    if rel_root == "."
                    else os.path.join(self._root_name, rel_root).replace("\\", "/")
                )
                for dname in sorted(dirs):
                    dpath = os.path.join(root, dname)
                    self._tar.add(dpath, arcname=f"{arc_dir}/{dname}", recursive=False)
                for fname in sorted(files):
                    fpath = os.path.join(root, fname)
                    if os.path.isfile(fpath):
                        self._tar.add(fpath, arcname=f"{arc_dir}/{fname}", recursive=False)
            except StopIteration:
                self._done_walk = True
                self._tar.close()
                break

    def read(self, size: int = FILE_CHUNK_BYTES) -> bytes:
        if self._closed:
            return b""
        self._fill_buffer(size)
        pos = self._buf.tell()
        self._buf.seek(0)
        data = self._buf.read(size)
        rest = self._buf.read()
        self._buf.seek(0)
        self._buf.truncate(0)
        self._buf.write(rest)
        if len(rest) == 0 and self._done_walk and pos == 0:
            self._closed = True
        return data

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            try:
                self._tar.close()
            except Exception:
                pass
            try:
                self._buf.close()
            except Exception:
                pass


@dataclass
class PendingOffer:
    is_folder: bool
    filename: str
    total_size: int
    decision_event: threading.Event = field(default_factory=threading.Event)
    accepted: bool = False


@dataclass
class IncomingTransfer:
    filename: str
    is_folder: bool
    total_size: int
    final_path: str
    temp_path: str
    fp: BinaryIO
    received_bytes: int = 0
    start_time: float = field(default_factory=time.monotonic)
    task: TaskID | None = None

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
        if self.task is not None:
            finish_task(self.task)
            self.task = None


def finish_task(task: TaskID) -> None:
    if _PROGRESS is not None:
        try:
            _PROGRESS.remove_task(task)
        except KeyError:
            pass
    release_progress()


class SecureChatSession:
    def __init__(
        self,
        sock: socket.socket,
        role: str,
        key: bytearray,
        salt_buf: bytearray,
        pipe_mode: bool = False,
    ) -> None:
        self.sock = sock
        self.role = role
        self.key = key
        self.salt_buf = salt_buf
        self.pipe_mode = pipe_mode
        self.send_lock = threading.Lock()
        self.stop_event = threading.Event()
        self.wipe_requested = False

        self.offer_lock = threading.Lock()
        self.pending_offer: PendingOffer | None = None
        self.outgoing_decision_event = threading.Event()
        self.outgoing_accepted: bool | None = None

        self.incoming: IncomingTransfer | None = None
        self.received_history: list[str] = []
        self.history_lock = threading.Lock()
        self.stdout_lock = threading.Lock()
        self._typing_until = 0.0

    def write_pipe_stdout(self, data: bytes) -> None:
        if not data:
            return
        with self.stdout_lock:
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()

    def send_encrypted(self, plaintext: bytes) -> None:
        with self.send_lock:
            blob = encrypt_frame(self.key, plaintext)
            send_raw_frame(self.sock, blob)

    def send_chat(self, text: str) -> None:
        self.send_encrypted(TAG_CHAT + text.encode("utf-8"))
        if not self.pipe_mode:
            render_chat("you", text)

    def watch_typing(self) -> None:
        """Ping the peer while keys wait in our console input queue."""
        last = 0.0
        while not self.stop_event.is_set():
            if _stdin_has_key():
                now = time.monotonic()
                if now - last >= TYPING_PING_SECONDS:
                    last = now
                    try:
                        self.send_encrypted(TAG_TYPING)
                    except Exception:
                        return
            self.stop_event.wait(0.15)

    def monitor_typing(self) -> None:
        """Show the peer typing hint while their pings are fresh."""
        while not self.stop_event.wait(0.2):
            set_typing(time.monotonic() < self._typing_until)

    def note_peer_text(self, msg: str) -> None:
        self._typing_until = 0.0
        set_typing(False)
        play_notification()
        render_chat("peer", msg)

    def send_pipe_chunk(self, chunk: bytes) -> None:
        self.send_encrypted(TAG_PIPE + chunk)

    def send_quit(self) -> None:
        try:
            self.send_encrypted(TAG_QUIT)
        except Exception:
            pass

    def _offer_kind_byte(self, is_folder: bool) -> bytes:
        return b"D" if is_folder else b"F"

    def _parse_offer(self, payload_after_tag: bytes) -> tuple[bool, int, str]:
        # payload_after_tag = kind (1B: 'F' or 'D') + uint64 size (8B) + b":" + filename
        if len(payload_after_tag) < 10:
            raise ValueError("Malformed transfer offer.")
        kind = payload_after_tag[:1]
        if kind not in (b"F", b"D"):
            raise ValueError(f"Unknown offer kind: {kind!r}")
        (total_size,) = struct.unpack("!Q", payload_after_tag[1:9])
        if payload_after_tag[9:10] != b":":
            raise ValueError("Missing ':' separator in transfer offer.")
        raw_name = payload_after_tag[10:].decode("utf-8", errors="replace")
        safe_name = sanitize_filename(raw_name)
        if kind == b"D" and not safe_name.endswith(".tar.gz"):
            safe_name = f"{safe_name}.tar.gz"
        return (kind == b"D"), total_size, safe_name

    def send_path(self, raw_path: str) -> None:
        expanded = os.path.expanduser(raw_path)
        if not os.path.exists(expanded):
            log_err(f"[!] Path not found: {expanded}")
            return

        is_dir = os.path.isdir(expanded)
        is_file = os.path.isfile(expanded)
        if not is_dir and not is_file:
            log_err(f"[!] Unsupported path type: {expanded}")
            return

        if is_dir:
            archive_reader = TarGzStreamReader(expanded)
            folder = sanitize_filename(os.path.basename(os.path.abspath(expanded))) or "folder"
            safe_name = f"{folder}.tar.gz"
            offer_size = archive_reader.estimated_size
        else:
            archive_reader = None
            safe_name = sanitize_filename(os.path.basename(expanded))
            offer_size = os.path.getsize(expanded)

        name_bytes = safe_name.encode("utf-8")
        # File header: b"F" + uint64 size + b":" + filename
        header_frame = TAG_FILE + struct.pack("!Q", offer_size) + b":" + name_bytes
        offer_frame = (
            TAG_OFFER
            + self._offer_kind_byte(is_dir)
            + struct.pack("!Q", offer_size)
            + b":"
            + name_bytes
        )

        kind_label = "folder (.tar.gz)" if is_dir else "file"
        log_err(
            f"[>] Offering {kind_label} '{safe_name}' (~{format_bytes(offer_size)}). "
            "Waiting for peer response..."
        )

        self.outgoing_decision_event.clear()
        self.outgoing_accepted = None

        try:
            self.send_encrypted(offer_frame)
            while not self.outgoing_decision_event.is_set():
                if self.stop_event.is_set():
                    if archive_reader is not None:
                        archive_reader.close()
                    return
                self.outgoing_decision_event.wait(timeout=0.2)

            if not self.outgoing_accepted:
                log_err(f"[!] Peer declined '{safe_name}'.")
                if archive_reader is not None:
                    archive_reader.close()
                return

            log_err(f"[>] Peer accepted '{safe_name}'. Sending...")
            self.send_encrypted(header_frame)

            transfer = Transfer(safe_name, offer_size if not is_dir else 0, "↑ send")

            if archive_reader is not None:
                try:
                    while not self.stop_event.is_set():
                        chunk = archive_reader.read(FILE_CHUNK_BYTES)
                        if not chunk:
                            break
                        self.send_encrypted(TAG_FILE + chunk)
                        transfer.update(len(chunk))
                finally:
                    archive_reader.close()
            else:
                with open(expanded, "rb") as fp:
                    while transfer.done_bytes < offer_size:
                        if self.stop_event.is_set():
                            raise RuntimeError("Session closed during file transfer.")
                        chunk = fp.read(FILE_CHUNK_BYTES)
                        if not chunk:
                            break
                        self.send_encrypted(TAG_FILE + chunk)
                        transfer.update(len(chunk))

            self.send_encrypted(TAG_EOF)
            transfer.finish()
            elapsed = max(time.monotonic() - transfer.start, 1e-6)
            rate = format_rate(transfer.done_bytes / elapsed)
            log_err(f"[+] Sent '{safe_name}' ({format_bytes(transfer.done_bytes)}) @ {rate}")
        except Exception as exc:
            if archive_reader is not None:
                archive_reader.close()
            log_err(f"[!] Failed to send '{safe_name}': {exc}")

    def respond_to_offer(self, accept: bool) -> bool:
        with self.offer_lock:
            offer = self.pending_offer
            if offer is None:
                return False
            self.pending_offer = None

        offer.accepted = accept
        offer.decision_event.set()
        try:
            self.send_encrypted(TAG_ACCEPT + (b"1" if accept else b"0"))
        except Exception:
            pass
        play_notification("accept" if accept else "decline")
        return True

    def _parse_file_header(self, payload_after_tag: bytes) -> tuple[int, str]:
        # payload_after_tag = uint64 size (8 bytes) + b":" + filename_bytes
        if len(payload_after_tag) < 9:
            raise ValueError("Malformed file header frame.")
        (file_size,) = struct.unpack("!Q", payload_after_tag[:8])
        if payload_after_tag[8:9] != b":":
            raise ValueError("Missing ':' separator in file header.")
        raw_name = payload_after_tag[9:].decode("utf-8", errors="replace")
        return file_size, sanitize_filename(raw_name)

    def _handle_offer_frame(self, payload_after_tag: bytes) -> None:
        is_folder, total_size, safe_name = self._parse_offer(payload_after_tag)
        kind_label = "folder (.tar.gz)" if is_folder else "file"
        offer = PendingOffer(is_folder=is_folder, filename=safe_name, total_size=total_size)
        with self.offer_lock:
            self.pending_offer = offer
        render_offer(safe_name, total_size, kind_label)
        play_notification("offer")

    def _handle_file_frame(self, payload_after_tag: bytes) -> None:
        if self.incoming is None:
            file_size, safe_name = self._parse_file_header(payload_after_tag)
            is_folder = safe_name.endswith(".tar.gz")
            final_path = allocate_collision_safe_path(RECV_DIR, safe_name)
            temp_path = final_path + ".part"
            if os.path.exists(temp_path):
                os.remove(temp_path)
            fp = open(temp_path, "wb")
            transfer = Transfer(safe_name, file_size if not is_folder else 0, "↓ recv")
            self.incoming = IncomingTransfer(
                filename=os.path.basename(final_path),
                is_folder=is_folder,
                total_size=file_size,
                final_path=final_path,
                temp_path=temp_path,
                fp=fp,
                task=transfer.task,
            )
            log_err(f"[<] Receiving '{self.incoming.filename}' -> {final_path}")
        else:
            inc = self.incoming
            inc.fp.write(payload_after_tag)
            inc.received_bytes += len(payload_after_tag)
            if inc.task is not None and _PROGRESS is not None:
                _PROGRESS.update(inc.task, completed=inc.received_bytes)

    def _finalize_incoming(self) -> None:
        inc = self.incoming
        if inc is None:
            return
        self.incoming = None
        try:
            inc.fp.flush()
            inc.fp.close()
            if not inc.is_folder and inc.total_size > 0 and inc.received_bytes != inc.total_size:
                raise OSError(f"Size mismatch: expected {inc.total_size}, got {inc.received_bytes}")
            os.replace(inc.temp_path, inc.final_path)
            elapsed = max(time.monotonic() - inc.start_time, 1e-6)
            digest = sha256_file(inc.final_path)
            with self.history_lock:
                self.received_history.append(inc.final_path)
            if inc.task is not None:
                if _PROGRESS is not None:
                    _PROGRESS.update(
                        inc.task,
                        completed=inc.total_size if inc.total_size > 0 else inc.received_bytes,
                    )
                finish_task(inc.task)
                inc.task = None
            rate = format_rate(inc.received_bytes / elapsed)
            log_err(f"[+] Saved '{inc.final_path}' ({format_bytes(inc.received_bytes)}) @ {rate}")
            log_err(f"[*] SHA-256: {digest}")
        except Exception as exc:
            inc.cleanup_partial()
            log_err(f"[!] Incomplete transfer for '{inc.filename}' discarded: {exc}")

    def receiver_loop(self) -> None:
        try:
            while not self.stop_event.is_set():
                wire_blob = recv_raw_frame(self.sock)
                plain = decrypt_frame(self.key, wire_blob)
                if not plain:
                    raise ValueError("Empty decrypted frame.")
                tag = plain[:1]
                body = plain[1:]

                if tag == TAG_MSG and len(body) >= 8:
                    # Legacy frame from an older build; the message id is ignored.
                    self.note_peer_text(body[8:].decode("utf-8", errors="replace"))
                elif tag == TAG_TYPING:
                    self._typing_until = time.monotonic() + TYPING_TTL
                elif tag == TAG_SEEN:
                    pass  # Legacy seen receipt from an older peer; ignored.
                elif tag == TAG_CHAT:
                    self.note_peer_text(body.decode("utf-8", errors="replace"))
                elif tag == TAG_PIPE:
                    if self.pipe_mode:
                        self.write_pipe_stdout(body)
                    else:
                        self.note_peer_text(body.decode("utf-8", errors="replace"))
                elif tag == TAG_OFFER:
                    self._handle_offer_frame(body)
                elif tag == TAG_ACCEPT:
                    self.outgoing_accepted = body == b"1"
                    self.outgoing_decision_event.set()
                    play_notification("accept" if body == b"1" else "decline")
                elif tag == TAG_FILE:
                    self._handle_file_frame(body)
                elif tag == TAG_EOF:
                    self._finalize_incoming()
                elif tag == TAG_QUIT:
                    log_err("\n[*] Peer ended the session (/quit).")
                    self.outgoing_accepted = False
                    self.outgoing_decision_event.set()
                    self.stop_event.set()
                    break
                else:
                    raise ValueError(f"Unknown frame tag: {tag!r}")
        except InvalidTag:
            log_err("\n[!] Decryption/authentication failed (wrong password or corrupted frame).")
            self.stop_event.set()
        except EOFError:
            if not self.stop_event.is_set():
                log_err("\n[*] Peer disconnected.")
            self.stop_event.set()
        except Exception as exc:
            if not self.stop_event.is_set():
                log_err(f"\n[!] Receiver error: {exc}")
            self.stop_event.set()
        finally:
            self.outgoing_accepted = False
            self.outgoing_decision_event.set()
            if self.incoming is not None:
                self.incoming.cleanup_partial()
                self.incoming = None

    def show_recv_status(self) -> None:
        os.makedirs(RECV_DIR, exist_ok=True)
        with self.history_lock:
            recent = list(self.received_history)
        with self.offer_lock:
            pending = self.pending_offer
        render_recv_status(RECV_DIR, pending, self.incoming, recent)

    def wipe_and_exit(self) -> None:
        """Abort transfers, delete partial files, zero keys, and exit immediately."""
        self.wipe_requested = True
        self.stop_event.set()
        self.outgoing_accepted = False
        self.outgoing_decision_event.set()
        if self.incoming is not None:
            self.incoming.cleanup_partial()
            self.incoming = None
        stop_progress()
        if not _quiet:
            _notice_mark()
            console.print()
            console.print(
                Panel(
                    Text(
                        "keys zeroed · partial files removed · no transcript on disk", style="ink"
                    ),
                    title=Text(" wipe ", style="err"),
                    title_align="left",
                    border_style="err",
                    padding=(0, 1),
                    expand=False,
                )
            )
        else:
            log_err("[!] WIPE executed: partial files removed, key buffers zeroed, exiting.")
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
        os._exit(0)

    def stream_stdin_pipe(self) -> None:
        """Stream piped stdin directly over encrypted TAG_PIPE frames with zero temp files."""
        try:
            while not self.stop_event.is_set():
                chunk = sys.stdin.buffer.read(FILE_CHUNK_BYTES)
                if not chunk:
                    break
                self.send_pipe_chunk(chunk)
        except Exception as exc:
            if not self.stop_event.is_set():
                log_err(f"[!] Stdin pipe error: {exc}")

    def sender_loop(self) -> None:
        stdin_is_tty = False
        try:
            stdin_is_tty = sys.stdin.isatty()
        except Exception:
            stdin_is_tty = False

        if not stdin_is_tty:
            log_err("[*] Stdin is piped; streaming chunks directly (zero temp files)...")
            self.stream_stdin_pipe()
            log_err(
                "[*] Stdin stream complete. Session stays open until /quit, /wipe, or disconnect."
            )

        if stdin_is_tty:
            threading.Thread(target=self.watch_typing, name="typing-send", daemon=True).start()

        try:
            while not self.stop_event.is_set():
                line = sys.stdin.readline()
                if line == "":
                    if stdin_is_tty:
                        self.stop_event.set()
                        self.send_quit()
                    else:
                        self.stop_event.wait(timeout=0.2)
                    continue

                text = line.rstrip("\r\n")
                if stdin_is_tty and not _quiet:
                    with _IO:
                        _clear_echoed_input(text or " ")
                if not text:
                    continue

                lower = text.strip().lower()
                if lower in ("y", "yes", "n", "no"):
                    if self.respond_to_offer(lower in ("y", "yes")):
                        continue

                if text == "/wipe":
                    self.wipe_and_exit()
                if text == "/quit":
                    self.send_quit()
                    self.stop_event.set()
                    break
                if text == "/recv":
                    self.show_recv_status()
                    continue
                if text in ("/help", "/?"):
                    render_commands()
                    continue
                if text.startswith("/send"):
                    parts = text.split(maxsplit=1)
                    if len(parts) < 2 or not parts[1].strip():
                        log_err("[!] Usage: /send <path>")
                        continue
                    self.send_path(parts[1].strip())
                    continue

                if self.pipe_mode:
                    self.send_pipe_chunk((text + "\n").encode("utf-8"))
                else:
                    self.send_chat(text)
        except KeyboardInterrupt:
            self.send_quit()
            self.stop_event.set()
        except Exception as exc:
            if not self.stop_event.is_set():
                log_err(f"[!] Send error: {exc}")
            self.stop_event.set()

    def close(self) -> None:
        if self.wipe_requested:
            return
        self.stop_event.set()
        if self.incoming is not None:
            self.incoming.cleanup_partial()
            self.incoming = None
        stop_progress()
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
        render_end("key material wiped")


def perform_handshake(
    sock: socket.socket,
    role: str,
    password: str,
    on_step: Callable[[str], None] | None = None,
) -> tuple[bytearray, bytearray]:
    """Exchange salts, derive shared key, and verify password via encrypted tokens."""
    step = on_step or (lambda _text: None)
    if role == "host":
        step("exchanging salts")
        host_salt = os.urandom(SALT_BYTES)
        send_raw_frame(sock, host_salt)
        join_salt = recv_raw_frame(sock)
        if len(join_salt) != SALT_BYTES:
            raise ValueError("Invalid client salt length.")
    elif role == "join":
        step("exchanging salts")
        host_salt = recv_raw_frame(sock)
        if len(host_salt) != SALT_BYTES:
            raise ValueError("Invalid host salt length.")
        join_salt = os.urandom(SALT_BYTES)
        send_raw_frame(sock, join_salt)
    else:
        raise ValueError(f"Unknown role: {role}")

    combined_salt = bytearray(host_salt + join_salt)
    step(f"deriving key · PBKDF2 {PBKDF2_ITERATIONS:,} rounds")
    key = derive_key(password, bytes(combined_salt))

    try:
        step("verifying peer")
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


def _run_session(
    conn: socket.socket, role: str, peer: str, key: bytearray, salt_buf: bytearray, pipe_mode: bool
) -> int:
    session = SecureChatSession(conn, role, key, salt_buf, pipe_mode=pipe_mode)
    render_connect(role, peer, session_digest(bytes(key)))
    if not pipe_mode:
        threading.Thread(target=session.monitor_typing, name="typing", daemon=True).start()
    rx = threading.Thread(target=session.receiver_loop, name="receiver", daemon=True)
    rx.start()
    try:
        session.sender_loop()
    finally:
        rx.join(timeout=2.0)
        session.close()
    return 0


def run_host(port: int, password: str, pipe_mode: bool) -> int:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("0.0.0.0", port))
    listener.listen(1)
    log_err(f"[*] Listening on 0.0.0.0:{port} · waiting for one peer")

    conn, addr = listener.accept()
    listener.close()
    peer = f"{addr[0]}:{addr[1]}"
    log_err(f"[*] {peer} connected")

    if _quiet or not console.is_terminal:
        key, salt_buf = perform_handshake(conn, "host", password)
    else:
        with console.status(Text("handshake", style="accent"), spinner="dots12") as status:
            key, salt_buf = perform_handshake(
                conn,
                "host",
                password,
                on_step=lambda text: status.update(Text(f"handshake · {text}", style="accent")),
            )
    log_err("[+] Authenticated")
    return _run_session(conn, "host", peer, key, salt_buf, pipe_mode)


def run_join(host: str, port: int, password: str, pipe_mode: bool) -> int:
    conn = socket.create_connection((host, port), timeout=15.0)
    conn.settimeout(None)
    peer = f"{host}:{port}"
    log_err(f"[*] Connected to {peer}")

    if _quiet or not console.is_terminal:
        key, salt_buf = perform_handshake(conn, "join", password)
    else:
        with console.status(Text("handshake", style="accent"), spinner="dots12") as status:
            key, salt_buf = perform_handshake(
                conn,
                "join",
                password,
                on_step=lambda text: status.update(Text(f"handshake · {text}", style="accent")),
            )
    log_err("[+] Authenticated")
    return _run_session(conn, "join", peer, key, salt_buf, pipe_mode)


def parse_args(argv: list[str]) -> tuple[str, str | None, int, str, bool]:
    pipe_mode = "--pipe" in argv
    args = [a for a in argv[1:] if a != "--pipe"]

    if len(args) == 3 and args[0] == "host":
        port = int(args[1])
        if not (1 <= port <= 65535):
            raise ValueError("Port must be between 1 and 65535.")
        password = args[2]
        if not password:
            raise ValueError("Password must not be empty.")
        return "host", None, port, password, pipe_mode

    if len(args) == 4 and args[0] == "join":
        target = args[1]
        port = int(args[2])
        if not (1 <= port <= 65535):
            raise ValueError("Port must be between 1 and 65535.")
        password = args[3]
        if not password:
            raise ValueError("Password must not be empty.")
        return "join", target, port, password, pipe_mode

    raise ValueError(
        "Usage:\n"
        "  python fathom.py host <port> <password> [--pipe]\n"
        "  python fathom.py join <host_ip_or_domain> <port> <password> [--pipe]"
    )


def main() -> int:
    global _quiet
    try:
        mode, target, port, password, pipe_mode = parse_args(sys.argv)
    except ValueError as exc:
        log_err(f"[!] {exc}")
        return 2

    _quiet = pipe_mode
    render_banner()
    if not _quiet:
        console.print(
            Text(
                "  password on argv is visible in shell history and ps · use a throwaway one",
                style="faint",
            )
        )
        console.print()

    try:
        if mode == "host":
            return run_host(port, password, pipe_mode)
        assert target is not None
        return run_join(target, port, password, pipe_mode)
    except PermissionError as exc:
        log_err(f"[!] Auth error: {exc}")
        return 1
    except Exception as exc:
        log_err(f"[!] Fatal error: {exc}")
        return 1
    finally:
        stop_progress()


if __name__ == "__main__":
    raise SystemExit(main())
