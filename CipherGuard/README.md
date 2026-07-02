# CipherGuard — PKE Security Simulation

Educational simulation of Public Key Encryption (PKE) applications:
secure email, VPN handshake/tunnel, and digital signatures.
Built for TechWiz 6 / Aptech "Sentinel of Secrets" — Ethical Codebreaking category.

## Identities
- **HR_Admin** — organization authority (RSA-2048 keypair)
- **Employee1 / Employee2 / Employee3** — each with their own RSA-2048 keypair

## Setup on Kali Linux

```bash
sudo apt update
sudo apt install -y python3-tk python3-pip
cd CipherGuard
pip3 install -r requirements.txt --break-system-packages
```

## Run

```bash
python3 main.py
```

## What each tab does
1. **Key Management** — generates RSA-2048 keypairs for HR_Admin + 3 Employees, stored in `keys/`.
2. **Secure Email** — hybrid RSA-OAEP + AES-256-GCM email encryption/decryption between any two identities.
3. **VPN Tunnel** — simulates the SSL/TLS-style handshake (RSA wraps a one-time AES session key) then bulk data through the tunnel via AES-256-GCM.
4. **Digital Signature** — RSA-PSS + SHA-256 sign/verify, with a one-click tamper test to prove integrity checking works.
5. **Comparison** — real timing benchmarks (RSA vs AES) plus a qualitative VPN-vs-Signature comparison table and recommendation.
6. **Simulation Log** — live event log with Start/Pause/Stop controls; also written to `logs/cipherguard.log`.

## Design notes / assumptions
- Private keys are stored unencrypted in `keys/` for demo simplicity — in production these would be password-protected or hardware-secured.
- Email and VPN both use **hybrid encryption** (RSA to wrap a symmetric key, AES for the actual data) because this is how real-world PKE-based systems work — pure RSA cannot efficiently encrypt arbitrary-length data.
- All cryptography uses the Python `cryptography` library (RSA-2048, OAEP/PSS padding, SHA-256, AES-256-GCM) — no home-grown crypto primitives.

## Project structure
```
CipherGuard/
├── main.py
├── requirements.txt
├── README.md
├── keys/                      (generated at runtime)
├── logs/cipherguard.log       (generated at runtime)
└── cipherguard/
    ├── keygen.py
    ├── email_module.py
    ├── vpn_module.py
    ├── signature_module.py
    ├── comparison.py
    ├── logger.py
    └── gui.py
```
