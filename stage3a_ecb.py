import os
import sys
import socket
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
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


def ecb_encrypt(key: bytes, plaintext: bytes) -> bytes:
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def ecb_decrypt(key: bytes, ciphertext: bytes) -> bytes:
    decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def run_server() -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen(1)
    print(f"[Stage 3A ECB Server] Listening on {HOST}:{PORT}...")

    conn, addr = srv.accept()
    print(f"[Stage 3A ECB Server] Connected by {addr}")

    try:
        salt = os.urandom(16)
        send_frame(conn, salt)
        key = derive_key(PASSPHRASE, salt)

        while True:
            ct = recv_frame(conn)
            pt = ecb_decrypt(key, ct)
            print(f"[Client (ECB decrypted)]: {pt.decode('utf-8')}")
            send_frame(conn, ecb_encrypt(key, f"OK: {len(pt)} bytes".encode("utf-8")))
    except ConnectionError:
        print("[Stage 3A ECB Server] Client disconnected.")
    finally:
        conn.close()
        srv.close()


def run_client() -> None:
    s = socket.create_connection((HOST, PORT))
    salt = recv_frame(s)
    key = derive_key(PASSPHRASE, salt)

    messages = [
        b"hello",
        b"hello",
        b"ATTACK AT DAWN!!ATTACK AT DAWN!!",
    ]

    for msg in messages:
        ct = ecb_encrypt(key, msg)
        print(f"[Client] Sending {msg!r} -> ciphertext ({len(ct)} bytes): {ct.hex()}")
        send_frame(s, ct)
        reply = ecb_decrypt(key, recv_frame(s))
        print(f"[Server]: {reply.decode('utf-8')}")

    s.close()


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("server", "client"):
        print("Usage: python stage3a_ecb.py [server|client]")
        sys.exit(1)
    if sys.argv[1] == "server":
        run_server()
    else:
        run_client()