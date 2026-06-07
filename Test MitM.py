"""@file Test MitM.py
@brief Standalone test suite for Man-in-the-Middle attack simulation and certificate validation.

Demonstrates that forged certificates are detected by the verification process,
ensuring the system is resistant to MitM attacks via X.509 signature validation.
"""

import hashlib
from additional_functions import generate_rsa_keys, verify_certificate, sign_public_key
from cryptography.hazmat.primitives import serialization
from additional_functions import generate_rsa_keys


def simulate_mitm_attack(ttp_pub_key, ttp_priv_key):
    """@brief Simulate a certificate forgery attack and test detection.
    
    Scenario:
    1. TTP issues a valid certificate for the server.
    2. An attacker forges a malicious certificate using their own key.
    3. The client attempts to verify the forged certificate using TTP's public key.
    4. Verification fails because the signature does not match TTP's key.
    
    @param ttp_pub_key TTP's public key in PEM format (string).
    @param ttp_priv_key TTP's private key object for signing valid certificates.
    @print Test results and conclusion about MitM resistance.
    """
    print("\nSymulacja ataku Man-in-the-Middle")

    # Generujemy poprawne dane serwera
    s_priv, s_pub = generate_rsa_keys()
    s_id = hashlib.sha256(b"SecureServer_2026").hexdigest()

    # TTP wystawia poprawny certyfikat
    valid_cert = sign_public_key(s_id, s_pub, ttp_priv_key)
    print("TTP wystawiło poprawny certyfikat dla Serwera.")

    # Symulacja działania Hakera (podmiana certyfikatu)
    h_priv, h_pub = generate_rsa_keys()

    # Haker tworzy własny certyfikat (niepodpisany przez to TTP lub podpisany przez kogoś innego)
    fake_cert = sign_public_key(s_id, h_pub, h_priv)
    print("[ATTACK] Haker podmienił certyfikat na sfałszowany.")

    # Weryfikacja przez Klienta
    print("[CLIENT] Próba weryfikacji otrzymanego certyfikatu...")
    try:
        verify_certificate(fake_cert, ttp_pub_key)
        print("TEST NIEPOWODZENIA: Klient zaakceptował fałszywy certyfikat!")
    except Exception as e:
        print(f"[SUCCESS] Klient odrzucił certyfikat: Podpis TTP jest nieprawidłowy.")
        print("Wniosek: System jest odporny na ataki MitM dzięki walidacji X.509.")


if __name__ == "__main__":
    ttp_priv, ttp_pub = generate_rsa_keys()

    ttp_pub_pem = ttp_pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()

    simulate_mitm_attack(ttp_pub_pem, ttp_priv)