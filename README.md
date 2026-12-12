@'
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
