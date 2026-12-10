# Defensive File Transfer Server (Python)

Server-side component of a secure client-server file transfer system implementing hybrid encryption (RSA + AES) and CRC32 integrity verification.

## Features
- Concurrent client registration and RSA public key management.
- AES session key generation and RSA-OAEP encryption (`PyCryptodome`).
- Encrypted file reception and CRC checksum validation (`cksum.py`).

## Prerequisites & Setup
- Python 3.x
- Install dependencies:

```bash
pip install -r requirements.txt
```

## How to Run
1. Configure the listening port inside `port.info`.
2. Start the server:

```bash
python server.py
```
