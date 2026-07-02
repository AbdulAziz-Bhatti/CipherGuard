"""
comparison.py
-------------
Comparison and Analysis Module (Functional Req. vii).

Runs REAL timing measurements for RSA key-wrap vs AES bulk-encrypt vs
RSA-PSS sign/verify, so the "performance overhead" metric in the report
is backed by actual numbers rather than a guess. Also returns a static
qualitative table for confidentiality-vs-authenticity and implementation
ease, since those aren't things you can literally time.
"""

import os
import time

from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cipherguard.logger import log_event


def run_performance_benchmark(private_key, public_key, sample_message: str, iterations: int = 20):
    """Times: RSA-OAEP wrap of an AES key, AES-GCM encrypt of the message,
    and RSA-PSS sign/verify -- averaged over `iterations` runs."""

    # RSA-OAEP key wrap timing (what VPN handshake / email do)
    aes_key = os.urandom(32)
    t0 = time.perf_counter()
    for _ in range(iterations):
        public_key.encrypt(
            aes_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
        )
    rsa_encrypt_ms = (time.perf_counter() - t0) / iterations * 1000

    # AES-GCM bulk encryption timing (what the VPN tunnel does)
    aesgcm = AESGCM(aes_key)
    nonce = os.urandom(12)
    data = sample_message.encode("utf-8")
    t0 = time.perf_counter()
    for _ in range(iterations):
        aesgcm.encrypt(nonce, data, None)
    aes_encrypt_ms = (time.perf_counter() - t0) / iterations * 1000

    # RSA-PSS sign timing (what digital signatures do)
    t0 = time.perf_counter()
    for _ in range(iterations):
        sig = private_key.sign(
            data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
    rsa_sign_ms = (time.perf_counter() - t0) / iterations * 1000

    # RSA-PSS verify timing
    t0 = time.perf_counter()
    for _ in range(iterations):
        public_key.verify(
            sig, data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
    rsa_verify_ms = (time.perf_counter() - t0) / iterations * 1000

    results = {
        "rsa_encrypt_ms": round(rsa_encrypt_ms, 4),
        "aes_encrypt_ms": round(aes_encrypt_ms, 4),
        "rsa_sign_ms": round(rsa_sign_ms, 4),
        "rsa_verify_ms": round(rsa_verify_ms, 4),
        "iterations": iterations,
    }
    log_event("COMPARISON", f"Performance benchmark completed: {results}")
    return results


QUALITATIVE_TABLE = [
    ("Primary Goal", "Confidentiality + secure key exchange", "Integrity + authenticity + non-repudiation"),
    ("Uses PKE for", "Brief handshake only (session key exchange)", "Every signature operation"),
    ("Bulk data crypto", "Symmetric (AES-256-GCM) — fast", "N/A — signatures don't encrypt content"),
    ("Protects against", "Eavesdropping, data interception", "Message tampering, impersonation, denial of sending"),
    ("Performance overhead", "Low after handshake (symmetric speed)", "Moderate — RSA op per message signed/verified"),
    ("Implementation ease", "Higher complexity (handshake + tunnel state)", "Simpler (single sign / verify call)"),
    ("Best suited for", "Ongoing private communication channels", "One-off authenticated, tamper-evident messages"),
]


def get_qualitative_comparison():
    return QUALITATIVE_TABLE


def recommend(results: dict) -> str:
    """Simple rule-of-thumb recommendation text combining both measured + qualitative factors."""
    return (
        "Neither mechanism replaces the other -- they solve different problems. "
        f"VPN-style encryption is the better choice when you need an ongoing confidential "
        f"channel, since after a one-time RSA handshake (~{results['rsa_encrypt_ms']} ms) it falls back to "
        f"fast symmetric AES-GCM (~{results['aes_encrypt_ms']} ms per message) for all bulk traffic. "
        f"Digital signatures are the better choice when the priority is proving who sent a "
        f"message and that it wasn't altered, even though each RSA-PSS sign/verify "
        f"(~{results['rsa_sign_ms']} ms / ~{results['rsa_verify_ms']} ms) costs more per-message than symmetric crypto. "
        "In production systems (e.g. TLS itself) both are typically combined: PKE for the "
        "handshake AND signatures for certificate/identity verification."
    )
