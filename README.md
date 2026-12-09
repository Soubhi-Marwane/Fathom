<div align="center">

# -- Fathom --

**A lightweight, two-party encrypted chat and file transfer tool over raw TCP.**

Every frame is sealed end-to-end with **AES-256-GCM** and **PBKDF2-HMAC-SHA256**.
Messages stream, files move in clean chunks with live progress, and no session
history is left behind on disk.

[![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Cipher](https://img.shields.io/badge/cipher-AES--256--GCM-0B7285?style=flat-square)](#-features)
[![KDF](https://img.shields.io/badge/KDF-PBKDF2--SHA256%20%C2%B7%20200k-0B7285?style=flat-square)](#-features)
[![Transport](https://img.shields.io/badge/transport-raw%20TCP-495057?style=flat-square)](#-features)
[![Footprint](https://img.shields.io/badge/chat%20on%20disk-none-2F9E44?style=flat-square)](#-features)
[![Dependency](https://img.shields.io/badge/dependency-cryptography-6C757D?style=flat-square)](https://pypi.org/project/cryptography/)

[**Features**](#-features) · [**Install**](#-requirements--installation) · [**Quick start**](#-quick-start) · [**Commands**](#-in-session-commands) · [**Connectivity**](#-how-to-connect-in-every-situation) · [**Troubleshooting**](#-troubleshooting) · [**Security**](#-security-notes)

</div>

---

## ✦ Features

| Feature                                    | What it does                                                                                                                                                                                             |
| :----------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 🔐 **End-to-end authenticated encryption** | Every frame is encrypted with AES-256-GCM using a fresh 12-byte random nonce and a 256-bit key derived via PBKDF2-HMAC-SHA256 (`200,000` iterations) from a shared session password and exchanged salts. |
| 🤝 **Mutual password verification**        | Both peers verify the shared secret immediately after the handshake using encrypted verification tokens checked in constant time (`hmac.compare_digest`).                                                |
| 📦 **Framing & file transfer**             | 4-byte big-endian length-prefixed frames (`1 MiB` max) carrying chat messages (`C`), file headers and `64 KiB` file chunks (`F`), EOF markers (`E`), and clean session termination (`Q`).                |
| 🛡️ **Safe file reception**                 | Incoming files are sanitized to basenames, saved under `./received/`, automatically renamed (`_1`, `_2`, ...) on filename collisions, and cleaned up automatically if a transfer is interrupted.         |
| 🧹 **Zero disk footprint for chat**        | Nothing is written to disk except explicitly received files. Key material is best-effort zeroed in memory when the session ends.                                                                         |

---

## ✦ Requirements & Installation

| Requirement    | Detail         |
| :------------- | :------------- |
| **Python**     | 3.9+           |
| **Dependency** | `cryptography` |

Install the single dependency:

```bash
pip install cryptography
```

On Windows, if `python` is not on your `PATH`, use `py`:

```powershell
py -m pip install cryptography
```

---

## ✦ Quick Start

### 1 · Host a session

The host listens on `0.0.0.0:<port>` and waits for one peer:

```bash
python fathom.py host <port> <password>
```

### 2 · Join a session

The peer connects to the host's IP address or domain name:

```bash
python fathom.py join <host_ip_or_domain> <port> <password>
```

> **Note** — Replace `python` with `py` on Windows if needed.

---

## ✦ In-Session Commands

Once connected:

```text
[*] Ready. Type messages or use /send <path>, /recv, /quit.
```

Type any message and press **Enter** to send it, or use one of the built-in commands:

| Command        | Description                                                                                            |
| :------------- | :----------------------------------------------------------------------------------------------------- |
| `/send <path>` | Encrypt and stream a file in `64 KiB` chunks with live percentage and throughput (`KiB/s` or `MiB/s`). |
| `/recv`        | Display the `./received/` folder path, active transfer status, and files received during the session.  |
| `/quit`        | Send an encrypted quit frame (`Q`), close the socket, and wipe key buffers.                            |

---

## ✦ How to Connect in Every Situation

Pick the scenario that matches where you and your peer are.

| Scenario                   | Use it when                                              | Address to join                                |
| :------------------------- | :------------------------------------------------------- | :--------------------------------------------- |
| **1 · Same device**        | Both windows run on one computer                         | `127.0.0.1` or `localhost`                     |
| **2 · Same local network** | Both computers share one router or hotspot               | `192.168.x.x` / `10.x.x.x`                     |
| **3 · Different networks** | Peers are in different cities or behind separate routers | ngrok, Tailscale, port forward, or a VPS relay |

### Scenario 1 · Same Device (Local Testing)

Use this when running both the host and peer on the same computer in two separate terminal windows.

**Terminal 1 (Host):**

```bash
python fathom.py host 2007 sessionpass123
```

**Terminal 2 (Peer):** Connect to loopback (`127.0.0.1` or `localhost` — **never** `0.0.0.0`):

```bash
python fathom.py join 127.0.0.1 2007 sessionpass123
```

### Scenario 2 · Same Local Network (Same Wi-Fi or LAN)

Use this when both computers are connected to the same home, office, or hotspot router.

**Step 1 — Find the host's local (LAN) IPv4 address.**

- **Windows:** Open PowerShell/CMD and run `ipconfig`. Look under your active Wi-Fi or Ethernet adapter for **IPv4 Address** (for example, `192.168.1.42`).
- **macOS / Linux:** Run `ip a` or `ifconfig` (or `ipconfig getifaddr en0` on macOS) to find your `192.168.x.x` or `10.x.x.x` address.

**Step 2 — Allow the port through the host firewall (if prompted).**

On Windows, allow inbound TCP traffic on your chosen port (e.g., `2007`) for Private networks in Windows Defender Firewall.

**Step 3 — Host starts the session.**

```bash
python fathom.py host 2007 sessionpass123
```

**Step 4 — Peer joins using the host's LAN IP.**

```bash
python fathom.py join 192.168.1.42 2007 sessionpass123
```

### Scenario 3 · Different Networks or Different Cities (Over the Internet)

When two people are in different locations behind separate home/mobile routers, private `192.168.x.x` addresses are not directly reachable. Choose whichever method fits your setup best.

<details open>
<summary><b>Option A · ngrok TCP tunnel — fastest setup, no router access needed</b></summary>

<br />

`ngrok tcp` creates a temporary public TCP endpoint that forwards traffic straight to the host's local port.
_(Note: ngrok requires a free account, authtoken, and a payment card on file for ID verification before opening `tcp` endpoints.)_

**1.** On the host, install ngrok, add your authtoken (`ngrok config add-authtoken <TOKEN>`), and start `fathom.py` in Terminal 1:

```bash
python fathom.py host 2007 sessionpass123
```

**2.** On the host, open a TCP tunnel to port `2007` in Terminal 2:

```bash
ngrok tcp 2007
```

Look at the `Forwarding` line in ngrok's output, for example:

```text
Forwarding   tcp://0.tcp.ngrok.io:14829 -> localhost:2007
```

**3.** On the peer (in another city), join using the exact ngrok hostname and port:

```bash
python fathom.py join 0.tcp.ngrok.io 14829 sessionpass123
```

</details>

<details open>
<summary><b>Option B · Tailscale mesh VPN — no port forwarding, no card required</b></summary>

<br />

Tailscale connects both computers into a private virtual network where each device gets a stable `100.x.y.z` IP address across cities.

**1.** Both people install Tailscale (`tailscale.com`) and sign in to the same Tailscale network (or share a node).

**2.** On the host, copy your Tailscale IPv4 address (e.g., `100.84.12.9`) and start the host:

```bash
python fathom.py host 2007 sessionpass123
```

**3.** On the peer, join directly using the host's Tailscale IP:

```bash
python fathom.py join 100.84.12.9 2007 sessionpass123
```

</details>

<details open>
<summary><b>Option C · Router port forwarding — direct public IP</b></summary>

<br />

Use this if the host controls their router and their ISP provides a real public IPv4 address (not behind CGNAT).

**1.** On the host, find your local LAN IP (`192.168.x.x`) and your router's public IP (`curl -s ifconfig.me`).

**2.** On the host router, log in to your router's admin page and create a **Port Forwarding** rule forwarding external **TCP** port `2007` to your host machine's LAN IP (`192.168.x.x`) on internal port `2007`.

**3.** On the host, start listening:

```bash
python fathom.py host 2007 sessionpass123
```

**4.** On the peer, join using the host's public IP:

```bash
python fathom.py join <HOST_PUBLIC_IP> 2007 sessionpass123
```

</details>

<details open>
<summary><b>Option D · Cloud VPS relay — SSH reverse port forward</b></summary>

<br />

If neither side can open router ports and you have access to any Linux VPS with a public IP:

**1.** Ensure `GatewayPorts yes` is enabled in `/etc/ssh/sshd_config` on the VPS (and reload `sshd`), and allow TCP port `2007` in the VPS firewall.

**2.** On the host, start `fathom.py` locally (`python fathom.py host 2007 sessionpass123`) and in another terminal forward the VPS port to your machine:

```bash
ssh -N -R 0.0.0.0:2007:127.0.0.1:2007 user@YOUR_VPS_IP
```

**3.** On the peer, connect to the VPS IP and port:

```bash
python fathom.py join YOUR_VPS_IP 2007 sessionpass123
```

</details>

---

## ✦ Troubleshooting

| Symptom                                                              | Cause and fix                                                                                                                                                                               |
| :------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `[WinError 10049] The requested address is not valid in its context` | You tried to `join 0.0.0.0`. `0.0.0.0` is only valid for binding/listening; use `127.0.0.1` for the same PC, `192.168.x.x` on the same Wi-Fi, or a public/tunnel address over the internet. |
| **`Connection refused`**                                             | Make sure the host started `fathom.py host <port> <password>` **before** the peer ran `join`, and verify both sides use the exact same port.                                                |
| **`Connection timed out`**                                           | A firewall, router NAT, or CGNAT is blocking the port. Check Windows/OS firewall rules on the host or switch to **Tailscale** or **ngrok**.                                                 |
| **`Authentication failed (wrong password)`**                         | Both peers must pass the exact same `<password>` string. Note that shells like bash/zsh may expand `$` characters unless wrapped in single quotes (`'marwane123$'`).                        |

---

## ✦ Security Notes

> **Read this before you use fathom on an untrusted network.**

- **CLI password exposure** — Because `<password>` is passed as a positional CLI argument, it is visible in shell history (`~/.bash_history`, PowerShell `ConsoleHost_history.txt`) and process listings (`ps` / Task Manager). Always use a disposable, single-session password.
- **No forward secrecy** — Session keys are derived from the shared password plus random exchanged salts rather than ephemeral Diffie-Hellman key exchange. If recorded ciphertext is saved and the password is later compromised, past traffic can be decrypted.
- **Network metadata remains visible** — While message text, file contents, and filenames are encrypted inside AES-256-GCM frames, an observer on the network can still see source/destination IPs, ports, timing, and approximate frame sizes.
- **Minimal disk footprint** — Chat messages and keys are never written to disk; only completed file transfers are saved in `./received/`.

---

<div align="center">

**fathom** — two peers, one shared password, nothing left on disk.

</div>
