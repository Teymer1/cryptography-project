# SCS_WE1213_Ulianych_Rylova

Secure authentication protocol with User, Server, and Trusted Third Party (TTP) using RSA-4096, AES-256, and X.509 certificates.

## Quick Start with Docker

### Requirements
- Docker and Docker Compose installed

### Run Services

```bash
docker-compose up --build
```

This starts:
- TTP service on `http://localhost:5000`
- Server service on `http://localhost:5001`
- Logs saved to `./logs/`

### Run Client (in another terminal)

```bash
python3 -m pip install -r requirements.txt
python3 client.py
```

### Stop Services

```bash
docker-compose down
```

## Project Components

- `TTP.py` - Trusted Third Party (port 5000)
- `server.py` - Service provider (port 5001)
- `client.py` - GUI client application
- `additional_functions.py` - Cryptographic utilities
- `Test MitM.py` - MitM attack simulator

## Algorithms

- RSA: 4096-bit keys with OAEP padding
- AES: 256-bit encryption in CFB mode
- Hash: SHA-256 for ID generation
- Certificates: X.509 signed by TTP

## Testing

### Normal authentication flow
1. Click "Uruchom Autoryzację" in client GUI
2. Wait for green LED (session active)
3. Enter message and click "Wyślij dane (AES)"

### MitM attack simulation
1. Click "Uruchom Symulację Ataku MitM"
2. Watch logs for attack detection
3. X.509 signature validation prevents the attack

## API Documentation

Generate with Doxygen:
```bash
doxygen Doxyfile
```
