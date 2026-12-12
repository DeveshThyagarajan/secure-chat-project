# Project Secure Chat (TCP Socket Cryptography Lab)

A Python client-server encrypted messaging system built over raw TCP sockets (`127.0.0.1:5000`) demonstrating progressive cryptographic security—from unauthenticated plaintext framing to PBKDF2 + AES-256-GCM authenticated encryption, common cryptographic failure modes (ECB patterns, nonce reuse, missing authentication tags, and replay attacks), and Ephemeral X25519 Perfect Forward Secrecy (PFS).

---

## Prerequisites & Setup

* **Python:** Python 3.13+ (on Windows, launch scripts with `py -3.13`)
* **Dependency:** `cryptography` (`>= 42.0`, tested with `50.0.1`)
* **Optional Packet Analysis:** Wireshark with Npcap Loopback Adapter enabled (`tcp.port == 5000`)

Install the required dependency:
```powershell
py -3.13 -m pip install cryptography
```

---

## Repository Structure

| File | Description |
| :--- | :--- |
| `framing.py` | Shared 4-byte big-endian length-prefixed framing module (`send_frame`, `recv_exact`, `recv_frame`) |
| `stage1_server.py` | Stage 1 plaintext TCP chat server (`127.0.0.1:5000`) |
| `stage1_client.py` | Stage 1 plaintext TCP chat client |
| `stage2_server.py` | Stage 2 authenticated encrypted server (16-byte random salt, PBKDF2-HMAC-SHA256 `600,000` iterations, AES-256-GCM) |
| `stage2_client.py` | Stage 2 authenticated encrypted client with fresh 12-byte random nonces per message |
| `stage3a_ecb.py` | Stage 3 Task A demonstration of deterministic AES-ECB ciphertext block repetition |
| `stage2_client_nonce_version.py` | Stage 3 Task B demonstration of AES-GCM nonce reuse across messages under the same session key |
| `stage3c_no_tag.py` | Stage 3 Task C standalone comparison of unauthenticated AES-CTR bit-flipping vs. AES-GCM tag verification |
| `stage3d_replay_server.py` | Stage 3 Task D server supporting `fixed` salt (vulnerable) and `random` per-session salt (protected) modes |
| `stage3d_replay.py` | Stage 3 Task D client capable of capturing and replaying encrypted frames (`capture` / `replay`) |
| `stage4_server.py` | Stage 4 (Bonus) Perfect Forward Secrecy server using HMAC-authenticated ephemeral X25519 + HKDF + AES-256-GCM |
| `stage4_client.py` | Stage 4 (Bonus) Perfect Forward Secrecy client using HMAC-authenticated ephemeral X25519 + HKDF + AES-256-GCM |

---

## Running Each Stage

> **Important:** All servers bind to `127.0.0.1:5000`. Always stop the active server (`Ctrl + C` / `Ctrl + Break`, or `Stop-Process` on port `5000`) before starting the next stage. Both Stage 2 and Stage 4 use the pre-shared passphrase `blue-penguin-42`.

### Stage 1: Plaintext TCP Framing
* **Terminal 1 (Server):**
  ```powershell
  py -3.13 stage1_server.py
  ```
* **Terminal 2 (Client):**
  ```powershell
  py -3.13 stage1_client.py
  ```

### Stage 2: PBKDF2 + AES-256-GCM Authenticated Chat
* **Terminal 1 (Server):**
  ```powershell
  py -3.13 stage2_server.py
  ```
* **Terminal 2 (Client):**
  ```powershell
  py -3.13 stage2_client.py
  ```
  *(Type `exit` in the client window to close the session cleanly.)*

### Stage 3: Cryptographic Vulnerability Demonstrations

* **Task A — AES-ECB Pattern Leakage:**
  * **Terminal 1:** `py -3.13 stage3a_ecb.py server`
  * **Terminal 2:** `py -3.13 stage3a_ecb.py client`

* **Task B — Nonce Reuse in AES-GCM:**
  * **Terminal 1:** `py -3.13 stage2_server.py`
  * **Terminal 2:** `py -3.13 stage2_client_nonce_version.py`

* **Task C — Unauthenticated AES-CTR Bit-Flipping vs. AES-GCM:**
  * **Terminal 1 (Standalone):** `py -3.13 stage3c_no_tag.py`

* **Task D — Replay Attack (Fixed Salt vs. Random Per-Session Salt):**
  1. **Vulnerable (`fixed` salt):**
     * **Terminal 1:** `py -3.13 stage3d_replay_server.py fixed`
     * **Terminal 2 (Capture):** `py -3.13 stage3d_replay.py capture`
     * **Terminal 2 (Replay):** `py -3.13 stage3d_replay.py replay` *(replay succeeds)*
  2. **Protected (`random` salt):**
     * **Terminal 1:** `py -3.13 stage3d_replay_server.py random`
     * **Terminal 2 (Replay):** `py -3.13 stage3d_replay.py replay` *(rejected with `InvalidTag`)*

### Stage 4 (Bonus): Ephemeral X25519 Key Exchange (Perfect Forward Secrecy)
* **Terminal 1 (Server):**
  ```powershell
  py -3.13 stage4_server.py
  ```
* **Terminal 2 (Client):**
  ```powershell
  py -3.13 stage4_client.py
  ```