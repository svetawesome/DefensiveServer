# Defensive File Transfer Server (Python)

Server-side component of a secure client-server file transfer system implementing hybrid encryption (RSA + AES) and CRC32 integrity verification.

## Related Repository
- **Client Component:** [client (C++)](https://github.com/svetawesome/client) — handles client registration, local key generation, and encrypted file transmission.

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

3. Run the C++ client from the [client](https://github.com/svetawesome/client) repository to register and send files.
