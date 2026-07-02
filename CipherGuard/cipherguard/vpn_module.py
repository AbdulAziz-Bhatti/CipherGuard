"""
vpn_module.py
-------------
Simulates VPN Handshake and Secure Tunnel Establishment (Functional Req. ii),
modelled loosely on the SSL/TLS handshake described in SRS section 1.2/1.3:

  Step 1 (HANDSHAKE / PKE):
     The connecting party (e.g. Employee) generates a random AES-256 session
     key locally, then encrypts it with the SERVER'S (HR_Admin's) RSA public
     key and "sends" it. This mirrors how TLS uses asymmetric crypto only
     briefly, to bootstrap trust.

  Step 2 (KEY UNWRAP):
     The server decrypts the session key using its RSA private key.
     Both sides now share the same symmetric key -> tunnel established.

  Step 3 (TUNNEL / BULK DATA):
     All further "packets" are encrypted using fast symmetric AES-256-GCM,
     which is what real VPNs use for actual traffic (asymmetric crypto is
     too slow for bulk data).

Each step is logged individually so the GUI can visualize the handshake
happening in real time.
"""

import os
import time
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cipherguard.logger import log_event

AES_KEY_SIZE = 32
NONCE_SIZE = 12


class VPNTunnel:
    """Represents one established VPN session between a client and the server (HR_Admin)."""

    def __init__(self):
        self.session_key = None
        self.established = False
        self.client_name = None
        self.server_name = None

    def handshake(self, client_name: str, server_name: str, server_public_key, delay: bool = True):
        """Step 1 + 2: PKE-based handshake to agree on a shared symmetric key."""
        log_event("VPN", f"[Handshake] {client_name} initiating connection to {server_name} ...")
        if delay:
            time.sleep(0.3)

        self.session_key = os.urandom(AES_KEY_SIZE)
        log_event("VPN", f"[Handshake] {client_name} generated ephemeral AES-256 session key.")
        if delay:
            time.sleep(0.3)

        wrapped_key = server_public_key.encrypt(
            self.session_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        log_event(
            "VPN",
            f"[Handshake] Session key encrypted with {server_name}'s RSA public key "
            f"and transmitted ({len(wrapped_key)} bytes).",
        )
        if delay:
            time.sleep(0.3)

        self.client_name = client_name
        self.server_name = server_name
        self.established = True
        log_event(
            "VPN",
            f"[Handshake] {server_name} decrypted session key with its private key. "
            f"Secure tunnel ESTABLISHED between {client_name} and {server_name}.",
        )
        return wrapped_key

    def unwrap_key_on_server(self, wrapped_key: bytes, server_private_key):
        """What the server side does with the wrapped key (kept separate for clarity/demo)."""
        return server_private_key.decrypt(
            wrapped_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

    def send_packet(self, plaintext: str) -> dict:
        """Step 3: bulk data through the tunnel, symmetric AES-256-GCM."""
        if not self.established:
            raise RuntimeError("Tunnel not established. Run handshake() first.")
        nonce = os.urandom(NONCE_SIZE)
        aesgcm = AESGCM(self.session_key)
        ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
        log_event(
            "VPN",
            f"[Tunnel] Packet sent {self.client_name} -> {self.server_name} "
            f"via AES-256-GCM ({len(ciphertext)} bytes).",
        )
        return {"nonce": nonce, "ciphertext": ciphertext}

    def receive_packet(self, packet: dict) -> str:
        if not self.established:
            raise RuntimeError("Tunnel not established.")
        aesgcm = AESGCM(self.session_key)
        plaintext = aesgcm.decrypt(packet["nonce"], packet["ciphertext"], None)
        log_event("VPN", f"[Tunnel] Packet decrypted successfully at {self.server_name}.")
        return plaintext.decode("utf-8")

    def close(self):
        log_event("VPN", f"[Tunnel] Session between {self.client_name} and {self.server_name} closed.")
        self.session_key = None
        self.established = False
