
import os
import socket
from pathlib import Path

from cryptography.exceptions import InvalidSignature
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
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    try:
        # Load the trusted server Ed25519 public key
        public_pem = Path("server_signing_public.pem").read_bytes()

        trusted_key = serialization.load_pem_public_key(public_pem)

        client.connect((HOST, PORT))
        print(f"[Client] Connected to {HOST}:{PORT}")

        # Receive server X25519 public key + Ed25519 signature
        signed_data = recv_frame(client)

        if len(signed_data) != 96:
            raise ValueError("Invalid signed server key message")

        server_public_bytes = signed_data[:32]
        signature = signed_data[32:]

        print("[Client] Received X25519 public key: 32 bytes")
        print("[Client] Received Ed25519 signature: 64 bytes")

        # Verify server's signature BEFORE trusting its public key
        trusted_key.verify(signature, server_public_bytes)

        print("[Client] Ed25519 signature VERIFIED.")
        print("[Client] Server public key is trusted.")

        server_public = X25519PublicKey.from_public_bytes(
            server_public_bytes
        )

        # Generate temporary client X25519 key pair
        client_private = X25519PrivateKey.generate()

        client_public_bytes = client_private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

        send_frame(client, client_public_bytes)
        print("[Client] Sent client public key: 32 bytes")

        # Derive shared secret and AES session key
        shared_secret = client_private.exchange(server_public)
        session_key = derive_key(shared_secret)

        del client_private, shared_secret

        aesgcm = AESGCM(session_key)

        print("[Client] X25519 key exchange completed.")
        print("[Client] HKDF session key derived.")
        print("[Client] AES-GCM chat ready.")
        print("Type 'exit' to quit.")

        while True:
            message = input("\nYou: ")

            if message.lower() == "exit":
                break

            nonce = os.urandom(12)

            ciphertext = aesgcm.encrypt(
                nonce,
                message.encode("utf-8"),
                None,
            )

            send_frame(client, nonce + ciphertext)

            response_frame = recv_frame(client)

            if len(response_frame) < 28:
                raise ValueError("Invalid encrypted response")

            response_nonce = response_frame[:12]
            response_ciphertext = response_frame[12:]

            plaintext = aesgcm.decrypt(
                response_nonce,
                response_ciphertext,
                None,
            )

            print("[Server]:", plaintext.decode("utf-8"))

    except InvalidSignature:
        print("[Client] SECURITY ALERT: Server signature INVALID!")
        print("[Client] Public key rejected. Connection aborted.")

    except (ConnectionError, OSError, ValueError) as error:
        print(f"[Client] Connection ended: {error}")

    finally:
        client.close()


if __name__ == "__main__":
    main()
