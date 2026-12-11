
import os

from cryptography.hazmat.primitives.ciphers import (
    Cipher, algorithms, modes
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


# ==========================================
# STAGE 3 - TASK C: NO AUTHENTICATION TAG
# ==========================================

plaintext = b"Pay RM100 to Ali"

# Change the character '1' into '9'
position = plaintext.index(b"1")


# ==========================================
# TEST 1: AES-CTR WITHOUT AUTHENTICATION
# ==========================================

print("=" * 50)
print("TEST 1: AES-CTR (WITHOUT AUTHENTICATION TAG)")
print("=" * 50)

key_ctr = os.urandom(32)
nonce_ctr = os.urandom(16)

# Encrypt original message
encryptor = Cipher(
    algorithms.AES(key_ctr),
    modes.CTR(nonce_ctr)
).encryptor()

ciphertext_ctr = (
    encryptor.update(plaintext) + encryptor.finalize()
)

# Modify ciphertext
modified_ctr = bytearray(ciphertext_ctr)
modified_ctr[position] ^= 0x08

# Decrypt modified ciphertext
decryptor = Cipher(
    algorithms.AES(key_ctr),
    modes.CTR(nonce_ctr)
).decryptor()

decrypted_ctr = (
    decryptor.update(bytes(modified_ctr))
    + decryptor.finalize()
)

print("Original message :", plaintext.decode())
print("Modified message :", decrypted_ctr.decode())
print("Result           : Message accepted")
print("Security         : Modification is not detected")


# ==========================================
# TEST 2: AES-GCM WITH AUTHENTICATION TAG
# ==========================================

print("\n" + "=" * 50)
print("TEST 2: AES-GCM (WITH AUTHENTICATION TAG)")
print("=" * 50)

key_gcm = AESGCM.generate_key(bit_length=256)
nonce_gcm = os.urandom(12)

aesgcm = AESGCM(key_gcm)

# Encrypt original message
encrypted_gcm = aesgcm.encrypt(
    nonce_gcm, plaintext, None
)

# Separate ciphertext and authentication tag
ciphertext_gcm = encrypted_gcm[:-16]
tag_gcm = encrypted_gcm[-16:]

# Modify ciphertext
modified_gcm = bytearray(ciphertext_gcm)
modified_gcm[position] ^= 0x08

# Combine modified ciphertext with original tag
modified_encrypted = bytes(modified_gcm) + tag_gcm

# Attempt decryption
try:
    decrypted_gcm = aesgcm.decrypt(
        nonce_gcm, modified_encrypted, None
    )

    print("Decrypted message :", decrypted_gcm.decode())
    print("Result            : Message accepted")

except InvalidTag:
    print("Decryption failed : Invalid authentication tag!")
    print("Result            : Message rejected")
    print("Security          : Modification detected")


# ==========================================
# FINAL COMPARISON
# ==========================================

print("\n" + "=" * 50)
print("FINAL COMPARISON")
print("=" * 50)

print("AES-CTR : Modified message was accepted.")
print("AES-GCM : Modified message was rejected.")
