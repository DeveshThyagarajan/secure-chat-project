import hmac
import hashlib
import os
import socket
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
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
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen(1)
    print(f"[Stage 4 Server] Listening on {HOST}:{PORT} (X25519 PFS)...")

    conn, addr = srv.accept()
    print(f"[Stage 4 Server] Connected by {addr}")

    try:
        # 1. Generate ephemeral X25519 keypair and send authenticated public key
        priv_key = X25519PrivateKey.generate()
        pub_bytes = priv_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        send_frame(conn, pub_bytes + sign_pubkey(pub_bytes))

        # 2. Receive and verify client's authenticated ephemeral public key
        peer_hello = recv_frame(conn)
        if len(peer_hello) != 64:
            print("[Stage 4 Server] REJECTED: invalid handshake length.")
            return
        peer_pub_bytes, peer_mac = peer_hello[:32], peer_hello[32:]
        if not hmac.compare_digest(sign_pubkey(peer_pub_bytes), peer_mac):
            print("[Stage 4 Server] REJECTED: ephemeral key HMAC verification failed (MitM or wrong passphrase).")
            return

        # 3. Compute X25519 shared secret, derive AES-256-GCM key via HKDF, and erase ephemeral secrets
        peer_pub = X25519PublicKey.from_public_bytes(peer_pub_bytes)
        shared_secret = priv_key.exchange(peer_pub)
        session_key = derive_pfs_key(shared_secret)
        del priv_key, shared_secret

        aesgcm = AESGCM(session_key)
        print("[Stage 4 Server] Ephemeral X25519 handshake complete. PFS session key active.")

        # 4. Encrypted chat loop
        while True:
            frame = recv_frame(conn)
            if len(frame) < 28:
                print("[Stage 4 Server] REJECTED: frame too short.")
                break
            nonce, body = frame[:12], frame[12:]
            try:
                plaintext = aesgcm.decrypt(nonce, body, None)
            except InvalidTag:
                print("[Stage 4 Server] REJECTED: message tampered or invalid tag.")
                break

            msg = plaintext.decode("utf-8", errors="replace")
            print(f"[Client (PFS decrypted)]: {msg}")

            reply_plain = f"OK (PFS): {len(plaintext)} bytes".encode("utf-8")
            reply_nonce = os.urandom(12)
            send_frame(conn, reply_nonce + aesgcm.encrypt(reply_nonce, reply_plain, None))

    except ConnectionError:
        print("[Stage 4 Server] Client disconnected.")
    finally:
        conn.close()
        srv.close()


if __name__ == "__main__":
    main()