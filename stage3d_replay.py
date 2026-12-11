import os
import socket
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from framing import recv_frame, send_frame

HOST = "127.0.0.1"
PORT = 5000
PASSPHRASE = "blue-penguin-42"

FRAME_FILE = "stage3d_captured_frame.bin"


def derive_key(passphrase: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600_000,
    )
    return kdf.derive(passphrase.encode("utf-8"))


def capture_frame() -> None:
    print("[*] Connecting to server to create an encrypted frame...")

    with socket.create_connection((HOST, PORT), timeout=10) as client:
        client.settimeout(10)

        salt = recv_frame(client)

        if len(salt) != 16:
            raise ValueError("Invalid salt received from server.")

        key = derive_key(PASSPHRASE, salt)
        aesgcm = AESGCM(key)

        plaintext = b"Pay RM100 to Ali"
        nonce = os.urandom(12)

        ciphertext = aesgcm.encrypt(nonce, plaintext, None)
        frame = nonce + ciphertext

        with open(FRAME_FILE, "wb") as file:
            file.write(frame)

        send_frame(client, frame)

        print("[+] Encrypted frame created and saved.")
        print(f"[+] File: {FRAME_FILE}")
        print(f"[+] Frame size: {len(frame)} bytes")

        try:
            response = recv_frame(client)
            reply_nonce = response[:12]
            reply_ciphertext = response[12:]

            reply = aesgcm.decrypt(
                reply_nonce,
                reply_ciphertext,
                None,
            )

            print("[+] Server response:", reply.decode())

        except (ConnectionError, socket.timeout):
            print("[-] No server response.")


def replay_frame() -> None:
    if not os.path.exists(FRAME_FILE):
        print("[-] Captured frame file not found.")
        print("Run capture mode first.")
        return

    with open(FRAME_FILE, "rb") as file:
        frame = file.read()

    if len(frame) < 28:
        print("[-] Invalid captured frame.")
        return

    print("[*] Connecting to server for replay test...")

    with socket.create_connection((HOST, PORT), timeout=10) as client:
        client.settimeout(10)

        salt = recv_frame(client)
        print(f"[+] New session salt received: {salt.hex()}")

        # Replay the old frame without creating a new encrypted message.
        send_frame(client, frame)

        try:
            response = recv_frame(client)
            print("[+] SERVER RESPONDED")
            print("[+] Replay appears to have been accepted.")

        except (ConnectionError, socket.timeout):
            print("[-] No response from server.")
            print("[-] Check the server terminal for rejection details.")


def main() -> None:
    if len(sys.argv) != 2:
        print("Usage:")
        print("python stage3d_replay.py capture")
        print("python stage3d_replay.py replay")
        return

    mode = sys.argv[1].lower()

    if mode == "capture":
        capture_frame()
    elif mode == "replay":
        replay_frame()
    else:
        print("Invalid mode. Use 'capture' or 'replay'.")


if __name__ == "__main__":
    main()
