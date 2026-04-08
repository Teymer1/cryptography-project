import hashlib, datetime, os
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography import x509
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.x509.oid import NameOID


def generate_rsa_keys():
    """Generuje parę kluczy RSA 4096 bitów."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    return private_key, private_key.public_key()

def generate_public_id(name):
    """Generuje ID za pomocą bezpiecznego haszowania."""
    return hashlib.sha256(name.encode()).hexdigest()

def sign_public_key(entity_id, public_key, ttp_private_key):
    """Tworzy certyfikat X.509 podpisany przez TTP."""
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, entity_id)])
    cert = x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(
        public_key).serial_number(x509.random_serial_number()).not_valid_before(
        datetime.datetime.utcnow()).not_valid_after(
        datetime.datetime.utcnow() + datetime.timedelta(days=10)).sign(
        ttp_private_key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.PEM)

def verify_certificate(cert_pem, ttp_public_key_pem):
    """Weryfikuje podpis TTP na certyfikacie (Ochrona przed MitM)."""
    cert = x509.load_pem_x509_certificate(cert_pem.encode() if isinstance(cert_pem, str) else cert_pem)
    ttp_pub = serialization.load_pem_public_key(ttp_public_key_pem.encode() if isinstance(ttp_public_key_pem, str) else ttp_public_key_pem)
    ttp_pub.verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), cert.signature_hash_algorithm)
    return cert.public_key()

def rsa_encrypt(public_key_obj, plaintext):
    """Szyfruje dane kluczem publicznym RSA."""
    return public_key_obj.encrypt(plaintext, padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None))

def rsa_decrypt(private_key, ciphertext):
    """Deszyfruje dane kluczem prywatnym RSA."""
    return private_key.decrypt(ciphertext, padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None))

def encrypt_aes(key, plaintext):
    """Szyfrowanie AES-256."""
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CFB(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(plaintext.encode()) + encryptor.finalize()
    return (iv + ciphertext).hex()

def decrypt_aes(key, hex_data):
    """Deszyfrowanie AES-256."""
    data = bytes.fromhex(hex_data)
    iv = data[:16]
    ciphertext = data[16:]
    cipher = Cipher(algorithms.AES(key), modes.CFB(iv))
    decryptor = cipher.decryptor()
    return (decryptor.update(ciphertext) + decryptor.finalize()).decode()