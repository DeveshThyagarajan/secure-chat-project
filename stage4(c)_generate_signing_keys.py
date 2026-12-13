
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

private_path = Path("server_signing_private.pem")
public_path = Path("server_signing_public.pem")

# Prevent accidentally replacing an existing signing key
if private_path.exists() or public_path.exists():
    raise SystemExit(
        "Signing key files already exist. "
        "Do not overwrite your existing keys."
    )

# Generate Ed25519 key pair
private_key = Ed25519PrivateKey.generate()
public_key = private_key.public_key()

# Export private key
private_pem = private_key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.NoEncryption(),
)

# Export public key
public_pem = public_key.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo,
)

private_path.write_bytes(private_pem)
public_path.write_bytes(public_pem)

print("[Success] Ed25519 key pair generated.")
print("[Success] server_signing_private.pem created.")
print("[Success] server_signing_public.pem created.")
