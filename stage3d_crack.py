
import json
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent

CAPTURE_FILE = BASE_DIR / "stage2_capture.json"
WORDLIST_FILE = BASE_DIR / "stage3d_wordlist.txt"

ITERATIONS = 600_000
KEY_LENGTH = 32


# --------------------------------------------------
# DERIVE KEY USING PBKDF2
# --------------------------------------------------

def derive_key(
    passphrase: str,
    salt: bytes,
    iterations: int = ITERATIONS
) -> bytes:

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LENGTH,
        salt=salt,
        iterations=iterations
    )

    return kdf.derive(passphrase.encode("utf-8"))


# --------------------------------------------------
# LOAD CAPTURE DATA
# --------------------------------------------------

def load_capture():

    if not CAPTURE_FILE.exists():
        raise FileNotFoundError(
            f"Capture file not found: {CAPTURE_FILE}"
        )

    data = json.loads(
        CAPTURE_FILE.read_text(encoding="utf-8")
    )

    salt = bytes.fromhex(data["salt"])
    nonce = bytes.fromhex(data["nonce"])
    ciphertext = bytes.fromhex(data["ciphertext"])
    tag = bytes.fromhex(data["tag"])

    if len(salt) != 16:
        raise ValueError("Salt must be 16 bytes.")

    if len(nonce) != 12:
        raise ValueError("Nonce must be 12 bytes.")

    if len(tag) != 16:
        raise ValueError("AES-GCM tag must be 16 bytes.")

    return salt, nonce, ciphertext + tag


# --------------------------------------------------
# LOAD WORDLIST
# --------------------------------------------------

def load_wordlist():

    if not WORDLIST_FILE.exists():
        raise FileNotFoundError(
            f"Wordlist not found: {WORDLIST_FILE}"
        )

    candidates = [
        line.strip()
        for line in WORDLIST_FILE.read_text(
            encoding="utf-8"
        ).splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]

    if not candidates:
        raise ValueError("Wordlist is empty.")

    return candidates


# --------------------------------------------------
# OFFLINE DICTIONARY ATTACK
# --------------------------------------------------

def main():

    print("=" * 55)
    print(" STAGE 3D - OFFLINE DICTIONARY ATTACK")
    print("=" * 55)

    salt, nonce, encrypted_data = load_capture()
    candidates = load_wordlist()

    print(f"\n[+] Salt loaded: {len(salt)} bytes")
    print(f"[+] Nonce loaded: {len(nonce)} bytes")
    print(f"[+] Encrypted data: {len(encrypted_data)} bytes")
    print(f"[+] Candidates loaded: {len(candidates)}")
    print(f"[+] PBKDF2 iterations: {ITERATIONS:,}")

    print("\n[*] Starting offline dictionary attack...\n")

    start_time = time.perf_counter()

    for number, candidate in enumerate(candidates, start=1):

        print(
            f"[{number}/{len(candidates)}] Testing: {candidate}"
        )

        key = derive_key(candidate, salt)

        try:
            plaintext = AESGCM(key).decrypt(
                nonce,
                encrypted_data,
                None
            )

        except InvalidTag:
            print("    [-] No match.")

        else:
            elapsed = time.perf_counter() - start_time

            print("\n" + "=" * 55)
            print("[+] PASSPHRASE FOUND!")
            print("=" * 55)

            print(f"[+] Passphrase: {candidate}")
            print(
                f"[+] Decrypted message: "
                f"{plaintext.decode('utf-8')}"
            )

            print(f"[+] Attempts: {number}")
            print(f"[+] Time taken: {elapsed:.4f} seconds")

            return

    elapsed = time.perf_counter() - start_time

    print("\n[-] No matching passphrase found.")
    print(f"[*] Total time: {elapsed:.4f} seconds")


# --------------------------------------------------

if __name__ == "__main__":
    try:
        main()

    except (FileNotFoundError, KeyError, ValueError,
            json.JSONDecodeError) as error:
        print(f"\n[ERROR] {error}")
