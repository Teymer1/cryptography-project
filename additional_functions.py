"""@file additional_functions.py
@brief Cryptographic utility functions for RSA, AES, X.509 certificates, and hashing.

Provides functions for key generation, encryption/decryption, certificate signing and validation,
and session key management using industry-standard algorithms (RSA-4096, AES-256, SHA-256).
"""

import hashlib, datetime, os
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography import x509
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.x509.oid import NameOID


def generate_rsa_keys():
    """@brief Generate a 4096-bit RSA key pair.
    
    @return Tuple (private_key, public_key) of cryptography RSA key objects.
    """
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    return private_key, private_key.public_key()

def generate_public_id(name):
    """@brief Generate a secure public ID using SHA-256 hash.
    
    @param name Entity name (string).
    @return Hexadecimal SHA-256 hash of the name.
    """
    return hashlib.sha256(name.encode()).hexdigest()

def sign_public_key(entity_id, public_key, ttp_private_key):
    """@brief Create and sign an X.509 certificate for the entity's public key.
    
    The certificate is signed by the TTP using its private key and is valid for 10 days.
    
    @param entity_id Unique entity identifier (string).
    @param public_key Public key object to be certified.
    @param ttp_private_key TTP's private key for signing.
    @return Certificate in PEM format (bytes).
    """
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, entity_id)])
    cert = x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(
        public_key).serial_number(x509.random_serial_number()).not_valid_before(
        datetime.datetime.utcnow()).not_valid_after(
        datetime.datetime.utcnow() + datetime.timedelta(days=10)).sign(
        ttp_private_key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.PEM)

def verify_certificate(cert_pem, ttp_public_key_pem):
    """@brief Verify X.509 certificate signature using TTP's public key (MitM protection).
    
    Validates that the certificate was signed by the trusted TTP.
    Raises an exception if the signature is invalid or certificate is forged.
    
    @param cert_pem Certificate in PEM format (string or bytes).
    @param ttp_public_key_pem TTP's public key in PEM format (string or bytes).
    @return Verified public key object extracted from the certificate.
    @throws InvalidSignature if certificate signature verification fails.
    """
    cert = x509.load_pem_x509_certificate(cert_pem.encode() if isinstance(cert_pem, str) else cert_pem)
    ttp_pub = serialization.load_pem_public_key(ttp_public_key_pem.encode() if isinstance(ttp_public_key_pem, str) else ttp_public_key_pem)
    ttp_pub.verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), cert.signature_hash_algorithm)
    return cert.public_key()

def rsa_encrypt(public_key_obj, plaintext):
    """@brief Encrypt data using RSA public key with OAEP padding.
    
    Uses OAEP with MGF1-SHA256 for secure asymmetric encryption.
    
    @param public_key_obj RSA public key object.
    @param plaintext Data to encrypt (bytes).
    @return Encrypted ciphertext (bytes).
    """
    return public_key_obj.encrypt(plaintext, padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None))

def rsa_decrypt(private_key, ciphertext):
    """@brief Decrypt data using RSA private key with OAEP padding.
    
    Reverses rsa_encrypt() using the same OAEP scheme.
    
    @param private_key RSA private key object.
    @param ciphertext Encrypted data (bytes).
    @return Decrypted plaintext (bytes).
    """
    return private_key.decrypt(ciphertext, padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None))

def encrypt_aes(key, plaintext):
    """@brief Encrypt data using AES-256 in CFB mode.
    
    @param key AES-256 key (32 bytes / 256 bits).
    @param plaintext Data to encrypt (string).
    @return Hex-encoded string containing IV (16 bytes) + ciphertext.
    """
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CFB(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(plaintext.encode()) + encryptor.finalize()
    return (iv + ciphertext).hex()

def decrypt_aes(key, hex_data):
    """@brief Decrypt data using AES-256 in CFB mode.
    
    Reverses encrypt_aes() by extracting IV and decrypting the ciphertext.
    
    @param key AES-256 key (32 bytes).
    @param hex_data Hex-encoded string (IV + ciphertext) from encrypt_aes().
    @return Decrypted plaintext (string).
    """
    data = bytes.fromhex(hex_data)
    iv = data[:16]
    ciphertext = data[16:]
    cipher = Cipher(algorithms.AES(key), modes.CFB(iv))
    decryptor = cipher.decryptor()
    return (decryptor.update(ciphertext) + decryptor.finalize()).decode()