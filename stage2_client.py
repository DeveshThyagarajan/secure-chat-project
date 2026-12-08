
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


def main():
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    try:
        client.connect((HOST, PORT))
        print("[Stage 2 Client] Connected to server.")

        # 1. Receive the server's 16-byte salt
        salt = recv_frame(client)

        if len(salt) != 16:
            raise ValueError("Invalid salt received from server.")

        print("[Stage 2 Client] Received 16-byte salt.")

        # 2. Derive the AES-256 key
        key = derive_key(PASSPHRASE, salt)
        aesgcm = AESGCM(key)

        print("[Stage 2 Client] Session key derived.")
        print("Encrypted chat is ready.")
        print("Type your message. Type 'exit' to quit.")

        # 3. Send and receive encrypted messages
        while True:
            message = input("You: ")

            if message.lower() == "exit":
                break

            plaintext = message.encode("utf-8")

            # Encrypt with a fresh 12-byte nonce
            nonce = os.urandom(12)
            ciphertext = aesgcm.encrypt(nonce, plaintext, None)

            # Send nonce + ciphertext and authentication tag
            send_frame(client, nonce + ciphertext)

            # Receive encrypted server response
            reply_frame = recv_frame(client)

            if len(reply_frame) < 28:
                raise ValueError("Invalid encrypted reply received.")

            reply_nonce = reply_frame[:12]
            reply_ciphertext = reply_frame[12:]

            try:
                reply_plaintext = aesgcm.decrypt(
                    reply_nonce, reply_ciphertext, None
                )
                print("[Server]:", reply_plaintext.decode("utf-8"))

            except InvalidTag:
                print("[Stage 2 Client] REJECTED: server reply authentication failed.")
                break

    except ConnectionRefusedError:
        print("[Stage 2 Client] Could not connect. Is the server running?")

    except ConnectionError:
        print("[Stage 2 Client] Server disconnected.")

    except InvalidTag:
        print("[Stage 2 Client] REJECTED: message authentication failed.")

    except ValueError as error:
        print("[Stage 2 Client]", error)

    finally:
        client.close()
        print("[Stage 2 Client] Disconnected.")


if __name__ == "__main__":
    main()
