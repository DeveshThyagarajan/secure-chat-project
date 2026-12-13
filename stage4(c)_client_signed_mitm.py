
import socket
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization

from framing import recv_frame

HOST = "127.0.0.1"
PORT = 5001


def main():
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    try:
        # Load the trusted server Ed25519 public key
        public_pem = Path("server_signing_public.pem").read_bytes()
        trusted_key = serialization.load_pem_public_key(public_pem)

        client.connect((HOST, PORT))
        print(f"[Client] Connected to MITM at {HOST}:{PORT}")

        # Receive substituted public key and original signature
        signed_data = recv_frame(client)

        if len(signed_data) != 96:
            raise ValueError("Invalid signed server message")

        server_public_bytes = signed_data[:32]
        signature = signed_data[32:]

        print("[Client] Received X25519 public key: 32 bytes")
        print("[Client] Received Ed25519 signature: 64 bytes")
        print("[Client] Verifying server signature...")

        # Verify before accepting or using the public key
        trusted_key.verify(signature, server_public_bytes)

        print("[Client] Ed25519 signature VERIFIED.")
        print("[Client] Server public key is trusted.")

    except InvalidSignature:
        print("[Client] SECURITY ALERT: Server signature INVALID!")
        print("[Client] MITM public key rejected.")
        print("[Client] Connection aborted.")

    except (ConnectionError, OSError, ValueError) as error:
        print(f"[Client] Connection ended: {error}")

    finally:
        client.close()


if __name__ == "__main__":
    main()
