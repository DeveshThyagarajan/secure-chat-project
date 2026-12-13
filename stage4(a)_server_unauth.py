
import os
import socket

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from framing import recv_frame, send_frame

HOST = "127.0.0.1"
PORT = 5000


def derive_key(shared_secret):
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"stage4-x25519-aesgcm",
    ).derive(shared_secret)


def main():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen(1)

    print(f"[Unauthenticated Server] Listening on {HOST}:{PORT}")

    conn, addr = server.accept()
    print(f"[Server] Connected by {addr}")

    try:
        # Generate server's ephemeral X25519 key pair
        server_private = X25519PrivateKey.generate()
        server_public = server_private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

        # Send 32-byte public key
        send_frame(conn, server_public)
        print(f"[Server] Sent X25519 public key: {len(server_public)} bytes")

        # Receive client's 32-byte public key
        client_public_bytes = recv_frame(conn)

        if len(client_public_bytes) != 32:
            raise ValueError("Invalid client public key length")

        print("[Server] Received client public key: 32 bytes")

        client_public = X25519PublicKey.from_public_bytes(
            client_public_bytes
        )

        shared_secret = server_private.exchange(client_public)
        session_key = derive_key(shared_secret)

        del server_private, shared_secret

        aesgcm = AESGCM(session_key)

        print("[Server] X25519 key exchange completed.")
        print("[Server] HKDF session key derived.")
        print("[Server] AES-GCM chat ready.")

        while True:
            frame = recv_frame(conn)

            if len(frame) < 28:
                print("[Server] Invalid encrypted frame.")
                break

            nonce = frame[:12]
            ciphertext = frame[12:]

            plaintext = aesgcm.decrypt(
                nonce, ciphertext, None
            )

            message = plaintext.decode("utf-8")
            print(f"[Client decrypted]: {message}")

            reply = f"OK: {len(plaintext)} bytes".encode()
            reply_nonce = os.urandom(12)

            encrypted_reply = aesgcm.encrypt(
                reply_nonce, reply, None
            )

            send_frame(conn, reply_nonce + encrypted_reply)

    except (ConnectionError, OSError, ValueError) as error:
        print(f"[Server] Connection ended: {error}")

    finally:
        conn.close()
        server.close()


if __name__ == "__main__":
    main()
