"""
email_module.py
----------------
Simulates Secure Email Communication using PKE (Functional Req. i).

Real-world email encryption (PGP/S-MIME) is HYBRID:
  1. Generate a random one-time AES-256 key ("session key").
  2. Encrypt the actual message body with AES-256-GCM (fast, handles any length).
  3. Encrypt that small AES key with the RECIPIENT'S RSA PUBLIC KEY (RSA-OAEP).
  4. Send: [RSA-encrypted AES key] + [AES-GCM ciphertext] + [nonce].

Only the recipient's private key can unwrap the AES key, and only then
can the message itself be decrypted. This is exactly what the SRS
describes in 1.2: "sender encrypts the message using the recipient's
public key... only the intended recipient can decrypt and read it."
"""

import os
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cipherguard.logger import log_event

AES_KEY_SIZE = 32   # 256-bit
NONCE_SIZE = 12


def encrypt_email(message: str, recipient_public_key, sender_name: str, recipient_name: str) -> dict:
    session_key = os.urandom(AES_KEY_SIZE)
    nonce = os.urandom(NONCE_SIZE)

    aesgcm = AESGCM(session_key)
    ciphertext = aesgcm.encrypt(nonce, message.encode("utf-8"), None)

    encrypted_session_key = recipient_public_key.encrypt(
        session_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    log_event(
        "EMAIL",
        f"{sender_name} -> {recipient_name}: message encrypted "
        f"(AES-256-GCM body + RSA-OAEP wrapped session key, "
        f"{len(ciphertext)} bytes ciphertext).",
    )

    return {
        "encrypted_session_key": encrypted_session_key,
        "nonce": nonce,
        "ciphertext": ciphertext,
        "sender": sender_name,
        "recipient": recipient_name,
    }


def decrypt_email(envelope: dict, recipient_private_key) -> str:
    session_key = recipient_private_key.decrypt(
        envelope["encrypted_session_key"],
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    aesgcm = AESGCM(session_key)
    plaintext = aesgcm.decrypt(envelope["nonce"], envelope["ciphertext"], None)

    log_event(
        "EMAIL",
        f"{envelope['recipient']} decrypted message from {envelope['sender']} successfully "
        f"(session key unwrapped with private key).",
    )
    return plaintext.decode("utf-8")
