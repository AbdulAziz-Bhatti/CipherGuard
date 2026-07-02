"""
signature_module.py
--------------------
Digital Signature Creation and Verification (Functional Req. iii).

Process:
  1. Sender hashes the message with SHA-256.
  2. Sender signs that hash with THEIR OWN RSA PRIVATE KEY (RSA-PSS padding).
  3. Receiver verifies the signature using the SENDER'S PUBLIC KEY.

If verification succeeds: integrity (message unchanged) + authenticity
(really came from that sender) + non-repudiation (sender can't deny it).
If the message is tampered with even slightly, verification fails.
"""

from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature

from cipherguard.logger import log_event


def sign_message(message: str, sender_private_key, sender_name: str) -> bytes:
    signature = sender_private_key.sign(
        message.encode("utf-8"),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )
    log_event("SIGNATURE", f"{sender_name} signed message (SHA-256 + RSA-PSS, {len(signature)} bytes).")
    return signature


def verify_signature(message: str, signature: bytes, sender_public_key, sender_name: str, verifier_name: str) -> bool:
    try:
        sender_public_key.verify(
            signature,
            message.encode("utf-8"),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        log_event(
            "SIGNATURE",
            f"{verifier_name} verified signature from {sender_name}: VALID "
            f"(integrity + authenticity + non-repudiation confirmed).",
        )
        return True
    except InvalidSignature:
        log_event(
            "SIGNATURE",
            f"{verifier_name} verified signature from {sender_name}: INVALID "
            f"(message may have been tampered with, or wrong key used).",
        )
        return False
