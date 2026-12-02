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


def derive_key(passphrase: str, salt: bytes, iterations: int = 600_000) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(passphrase.encode("utf-8"))


def main() -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen(1)
    print(f"[Stage 2 Server] Listening on {HOST}:{PORT}...")

    conn, addr = srv.accept()
    print(f"[Stage 2 Server] Connected by {addr}")

    try:
        # 1. Generate and send fresh 16-byte random salt as the first frame
        salt = os.urandom(16)
        send_frame(conn, salt)

        # 2. Derive 32-byte AES-256 key with PBKDF2-HMAC-SHA256 (600,000 iterations)
        key = derive_key(PASSPHRASE, salt)
        aesgcm = AESGCM(key)
        print("[Stage 2 Server] Session key derived. Waiting for encrypted messages...")

        # 3. Receive, decrypt, and reply in a loop
        while True:
            frame = recv_frame(conn)
            if len(frame) < 12 + 16:
                print("[Stage 2 Server] REJECTED: frame too short.")
                break

            nonce, body = frame[:12], frame[12:]
            try:
                plaintext = aesgcm.decrypt(nonce, body, None)
            except InvalidTag:
                print("[Stage 2 Server] REJECTED: wrong passphrase, or the message was changed.")
                break

            msg = plaintext.decode("utf-8", errors="replace")
            print(f"[Client (decrypted)]: {msg}")

            # Encrypt reply using a fresh 12-byte random nonce
            reply_plain = f"OK: {len(plaintext)} bytes".encode("utf-8")
            reply_nonce = os.urandom(12)
            reply_sealed = aesgcm.encrypt(reply_nonce, reply_plain, None)
            send_frame(conn, reply_nonce + reply_sealed)

    except ConnectionError:
        print("[Stage 2 Server] Client disconnected.")
    finally:
        conn.close()
        srv.close()


if __name__ == "__main__":
    main()