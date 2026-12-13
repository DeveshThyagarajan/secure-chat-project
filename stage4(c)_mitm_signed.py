
import socket

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
)

from framing import recv_frame, send_frame

HOST = "127.0.0.1"
SERVER_PORT = 5000
MITM_PORT = 5001


def main():
    proxy = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    proxy.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    proxy.bind((HOST, MITM_PORT))
    proxy.listen(1)

    print(f"[Signed MITM] Listening on {HOST}:{MITM_PORT}")

    client_conn = None
    server_conn = None

    try:
        # Accept signed client connection
        client_conn, client_addr = proxy.accept()
        print(f"[MITM] Client connected: {client_addr}")

        # Connect to the real signed server
        server_conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_conn.connect((HOST, SERVER_PORT))
        print("[MITM] Connected to real signed server.")

        # Receive the genuine X25519 public key + Ed25519 signature
        signed_data = recv_frame(server_conn)

        if len(signed_data) != 96:
            raise ValueError("Invalid signed server message")

        original_public_key = signed_data[:32]
        original_signature = signed_data[32:]

        print("[MITM] Received genuine public key: 32 bytes")
        print("[MITM] Received genuine signature: 64 bytes")

        # Generate an attacker's X25519 public key
        attacker_private = X25519PrivateKey.generate()

        fake_public_key = attacker_private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

        del attacker_private

        # Compare genuine and substituted public keys
        print(
            "[MITM] Fake key equals original key:",
            fake_public_key == original_public_key,
        )

        # Replace public key but preserve the original signature
        forged_data = fake_public_key + original_signature

        send_frame(client_conn, forged_data)

        print("[MITM] Replaced server public key with fake key.")
        print("[MITM] Forwarded original Ed25519 signature unchanged.")
        print("[MITM] Waiting for client's signature verification result...")

        # Client should reject the substituted public key
        try:
            response = client_conn.recv(1)

            if response == b"":
                print("[MITM] Client closed connection after rejection.")

        except OSError as error:
            print(f"[MITM] Client connection ended: {error}")

    except (ConnectionError, OSError, ValueError) as error:
        print(f"[MITM] Connection ended: {error}")

    finally:
        if client_conn:
            client_conn.close()

        if server_conn:
            server_conn.close()

        proxy.close()
        print("[MITM] Proxy stopped.")


if __name__ == "__main__":
    main()
