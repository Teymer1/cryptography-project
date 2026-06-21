# Secure Distributed Authentication & Communication System

A secure authentication and data exchange protocol emulating a Public Key Infrastructure (PKI) environment. The system coordinates trusted communication between a User (Client), an Application Server, and a Trusted Third Party (TTP) acting as a Certificate Authority (CA).

## Features & Cryptographic Architecture
- **Asymmetric Encryption:** RSA-4096 with OAEP padding (SHA-256) for non-repudiation, initial handshakes, and secure key distribution.
- **Symmetric Encryption:** AES-256 in CFB mode utilizing cryptographically secure pseudorandom session keys (`os.urandom`) for message data confidentiality.
- **Identity Binding:** X.509 identity certificates generated, signed, and validated via the TTP root key layer.
- **Node Identifiers:** Immutable deterministic identity tokens hashed via SHA-256.

## Quick Start with Docker

### Prerequisites
- Docker and Docker Compose installed natively on the host machine.

### 1. Spin Up Network Services

From the root directory of the project, execute the following command to build and launch the isolated microservices network:

```bash
docker-compose up --build
```

## This sequence automatically provisions:

- TTP Service Node listening locally on http://localhost:5000
- Application Server Node listening locally on http://localhost:5001
- Persistent Log Management storing state events securely inside the ./logs/ directory.

## System Architecture Blueprint
- TTP.py — Trusted Third Party registry and certificate signing endpoint (Port 5000).
- server.py — Isolated backend application service provider (Port 5001).
- client.py — Multi-threaded Tkinter graphical interface for data package distribution and attack testing.
- additional_functions.py — Unified cryptographic primitives containing cipher configurations, padding controls, and validation logic.
- Test MitM.py — Automated script validating network signature check boundaries.

## Verification & Attack Testing Scenarios
### Standard Authentication & Session Lifecycle
- Trigger the link sequence by clicking the "Run Authentication" button inside the client GUI.
- Monitor real-time logs; wait until the status indicator switches to an active state (Green LED).
- Select an active service from the option grid, pass a custom text string, and deploy encryption via "Send Data (AES)".

### Active Man-in-the-Middle (MitM) Intrusion Simulation
- Press the "Run MitM Attack Simulation" button embedded within the specialized verification sub-frame.
- Inspect the terminal log stream to watch active mitigation mechanisms intercepting duplicate entity binding requests.
- The X.509 asymmetric validation structure successfully isolates the spoofed identity request and aborts unauthorized connections.
