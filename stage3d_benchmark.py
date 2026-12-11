
import os
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


BASE_DIR = Path(__file__).resolve().parent
WORDLIST_FILE = BASE_DIR / "stage3d_wordlist.txt"

TEST_PASSPHRASE = "blue-penguin-42"
TEST_MESSAGE = b"PBKDF2 benchmark test"

# Different iterations and number of repeated attacks.
BENCHMARK_SETTINGS = {
    1: 1000,
    1000: 100,
    600_000: 5
}


def derive_key(passphrase, salt, iterations):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations
    )
    return kdf.derive(passphrase.encode("utf-8"))


def load_candidates():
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

    if TEST_PASSPHRASE not in candidates:
        raise ValueError(
            "Test passphrase must exist in the wordlist."
        )

    # Put the correct candidate last so every round
    # tests the same number of candidates.
    candidates = [
        word for word in candidates
        if word != TEST_PASSPHRASE
    ]
    candidates.append(TEST_PASSPHRASE)

    return candidates


def create_test_packet(iterations):
    salt = os.urandom(16)
    nonce = os.urandom(12)

    key = derive_key(
        TEST_PASSPHRASE,
        salt,
        iterations
    )

    encrypted = AESGCM(key).encrypt(
        nonce,
        TEST_MESSAGE,
        None
    )

    return salt, nonce, encrypted


def test_candidates(packet, candidates, iterations):
    salt, nonce, encrypted = packet

    attempts = 0

    for candidate in candidates:
        attempts += 1

        key = derive_key(candidate, salt, iterations)

        try:
            plaintext = AESGCM(key).decrypt(
                nonce,
                encrypted,
                None
            )

        except InvalidTag:
            continue

        if plaintext == TEST_MESSAGE:
            return attempts

    raise RuntimeError("Correct passphrase was not found.")


def main():
    candidates = load_candidates()

    print("=" * 60)
    print("       STAGE 3D - PBKDF2 PERFORMANCE BENCHMARK")
    print("=" * 60)

    print(f"\nCandidates per attack: {len(candidates)}")
    print(f"Test passphrase: {TEST_PASSPHRASE}")

    print("\nPreparing test data and running benchmark...\n")

    results = []

    for iterations, rounds in BENCHMARK_SETTINGS.items():

        # Generate a separate test packet for each round.
        # Encryption and setup time are excluded from
        # the measured dictionary-attack time.
        packets = [
            create_test_packet(iterations)
            for _ in range(rounds)
        ]

        total_attempts = 0
        start = time.perf_counter()

        for packet in packets:
            total_attempts += test_candidates(
                packet,
                candidates,
                iterations
            )

        elapsed = time.perf_counter() - start
        rate = total_attempts / elapsed

        results.append(
            (iterations, total_attempts, elapsed, rate)
        )

    print("\n" + "=" * 72)
    print(
        f"{'Iterations':<15}"
        f"{'Attempts':<15}"
        f"{'Time (s)':<15}"
        f"{'Tests/second':<15}"
    )
    print("=" * 72)

    for iterations, attempts, elapsed, rate in results:
        print(
            f"{iterations:<15,}"
            f"{attempts:<15,}"
            f"{elapsed:<15.4f}"
            f"{rate:<15.2f}"
        )

    print("=" * 72)
    print("\nBenchmark completed.")


if __name__ == "__main__":
    try:
        main()
    except (FileNotFoundError, ValueError, RuntimeError) as error:
        print(f"\n[ERROR] {error}")

