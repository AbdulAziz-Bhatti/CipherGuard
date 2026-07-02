"""
keygen.py
---------
Generates and manages RSA-2048 keypairs for:
  - HR_Admin   (the organization's central authority)
  - Employee1, Employee2, Employee3

Each identity gets:
  keys/<name>_private.pem   (PKCS8, unencrypted for demo simplicity)
  keys/<name>_public.pem    (SubjectPublicKeyInfo)

ASSUMPTION (documented for the ReadMe): private keys are stored
unencrypted on disk purely for classroom/demo purposes. In a real
deployment these would be password-protected or held in an HSM.
"""

import os
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

from cipherguard.logger import log_event

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEYS_DIR = os.path.join(BASE_DIR, "keys")
os.makedirs(KEYS_DIR, exist_ok=True)

IDENTITIES = ["HR_Admin", "Employee1", "Employee2", "Employee3"]


def _private_path(name):
    return os.path.join(KEYS_DIR, f"{name}_private.pem")


def _public_path(name):
    return os.path.join(KEYS_DIR, f"{name}_public.pem")


def generate_keypair(name: str, key_size: int = 2048):
    """Generate and persist an RSA keypair for a given identity."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    public_key = private_key.public_key()

    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    with open(_private_path(name), "wb") as f:
        f.write(priv_pem)
    with open(_public_path(name), "wb") as f:
        f.write(pub_pem)

    log_event("KEYGEN", f"Generated {key_size}-bit RSA keypair for '{name}'.")
    return private_key, public_key


def generate_all_identities(force: bool = False):
    """Generate keys for HR_Admin + 3 Employees if they don't already exist."""
    for name in IDENTITIES:
        if force or not (os.path.exists(_private_path(name)) and os.path.exists(_public_path(name))):
            generate_keypair(name)
        else:
            log_event("KEYGEN", f"Keypair for '{name}' already exists, skipped.")


def load_private_key(name: str):
    with open(_private_path(name), "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def load_public_key(name: str):
    with open(_public_path(name), "rb") as f:
        return serialization.load_pem_public_key(f.read())


def keys_exist(name: str) -> bool:
    return os.path.exists(_private_path(name)) and os.path.exists(_public_path(name))


def list_identities():
    return IDENTITIES
