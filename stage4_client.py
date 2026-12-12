import hmac
import hashlib
import os
import socket
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from framing import recv_frame, send_frame

HOST = "127.0.0.1"
PORT = 5000
PASSPHRASE = b"blue-penguin-42"


def sign_pubkey(pub_bytes: bytes) -> bytes:
    return hmac.new(PASSPHRASE, pub_bytes, hashlib.sha256).digest()


def derive_pfs_key(shared_secret: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"stage4-pfs-aesgcm",
    ).derive(shared_secret)


def main() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((HOST, PORT))
    print(f"[Stage 4 Client] Connected to {HOST}:{PORT}")

    try:
        # 1. Receive and verify server's ephemeral X25519 public key
        srv_hello = recv_frame(sock)
        if len(srv_hello) != 64:
            print("[Stage 4 Client] REJECTED: invalid handshake length.")
            return
        srv_pub_bytes, srv_mac = srv_hello[:32], srv_hello[32:]
        if not hmac.compare_digest(sign_pubkey(srv_pub_bytes), srv_mac):
            print("[Stage 4 Client] REJECTED: server HMAC verification failed.")
            return

        # 2. Generate client's ephemeral X25519 keypair and send authenticated public key
        priv_key = X25519PrivateKey.generate()
        pub_bytes = priv_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        send_frame(sock, pub_bytes + sign_pubkey(pub_bytes))

        # 3. Compute shared secret, derive AES-256-GCM key, and erase ephemeral secrets
        srv_pub = X25519PublicKey.from_public_bytes(srv_pub_bytes)
        shared_secret = priv_key.exchange(srv_pub)
        session_key = derive_pfs_key(shared_secret)
        del priv_key, shared_secret

        aesgcm = AESGCM(session_key)
        print("[Stage 4 Client] Ephemeral X25519 handshake complete. Type 'exit' to quit.")

        while True:
            msg = input("You: ")
            if msg.strip().lower() == "exit":
                break
            nonce = os.urandom(12)
            ciphertext = aesgcm.encrypt(nonce, msg.encode("utf-8"), None)
            send_frame(sock, nonce + ciphertext)

            reply_frame = recv_frame(sock)
            r_nonce, r_body = reply_frame[:12], reply_frame[12:]
            reply = aesgcm.decrypt(r_nonce, r_body, None).decode("utf-8")
            print(f"[Server]: {reply}")

    except ConnectionError:
        print("[Stage 4 Client] Disconnected.")
    finally:
        sock.close()


if __name__ == "__main__":
    main()