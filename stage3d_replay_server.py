
import os
import socket

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

from framing import recv_frame, send_frame

HOST = "127.0.0.1"
PORT = 5000

PASSPHRASE = "blue-penguin-42"

# Fixed salt for the weak replay experiment.
FIXED_SALT = b"ReplayAttack1234"  # Exactly 16 bytes


def derive_key(passphrase: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600_000,
    )
    return kdf.derive(passphrase.encode("utf-8"))


def run_server(salt_mode: str) -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen(5)

    print("=" * 55)
    print(" STAGE 3D - REPLAY ATTACK SERVER")
    print("=" * 55)
    print(f"Salt mode: {salt_mode.upper()}")
    print(f"Listening on {HOST}:{PORT}")
    print("Waiting for client...\n")

    try:
        while True:
            conn, addr = server.accept()

            with conn:
                print(f"\n[+] Client connected: {addr}")

                if salt_mode == "fixed":
                    salt = FIXED_SALT
                else:
                    salt = os.urandom(16)

                send_frame(conn, salt)
                print(f"[+] Salt sent: {salt.hex()}")

                key = derive_key(PASSPHRASE, salt)
                aesgcm = AESGCM(key)

                try:
                    frame = recv_frame(conn)

                    if len(frame) < 28:
                        print("[-] Rejected: frame too short.")
                        continue

                    nonce = frame[:12]
                    ciphertext_and_tag = frame[12:]

                    try:
                        plaintext = aesgcm.decrypt(
                            nonce,
                            ciphertext_and_tag,
                            None
                        )

                        print("[+] MESSAGE ACCEPTED")
                        print("[+] Decrypted message:", plaintext.decode(
                            "utf-8", errors="replace"
                        ))

                        reply_nonce = os.urandom(12)
                        reply = aesgcm.encrypt(
                            reply_nonce,
                            b"Replay test received",
                            None
                        )
                        send_frame(conn, reply_nonce + reply)

                    except InvalidTag:
                        print("[-] MESSAGE REJECTED")
                        print("[-] Authentication failed: invalid AES-GCM tag.")

                except ConnectionError:
                    print("[-] Client disconnected before sending a frame.")

    except KeyboardInterrupt:
        print("\n[!] Server stopped.")

    finally:
        server.close()


if __name__ == "__main__":
    import sys

    if len(sys.argv) != 2 or sys.argv[1] not in ("fixed", "random"):
        print("Usage:")
        print("python stage3d_replay_server.py fixed")
        print("python stage3d_replay_server.py random")
        raise SystemExit(1)

    run_server(sys.argv[1])
