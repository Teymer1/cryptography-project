"""@file TTP.py
@brief Trusted Third Party (TTP) authentication service.

Implements a Flask-based TTP service that:
- Registers and authenticates users and servers
- Issues and signs X.509 certificates for public keys
- Generates and distributes encrypted session keys
- Maintains a secure directory of registered entities

Runs on port 5000. All operations are logged.
"""

from flask import Flask, request, jsonify
import os, logging
from additional_functions import generate_rsa_keys, sign_public_key, rsa_encrypt
from cryptography.hazmat.primitives import serialization

app = Flask(__name__)
logging.basicConfig(filename='/app/logs/ttp.log', level=logging.INFO, format='%(asctime)s - %(message)s')

ttp_private, ttp_public = generate_rsa_keys()
directory = {}


@app.route('/login', methods=['POST'])
def login():
    """@brief Handle entity registration and login to TTP."""
    data = request.json
    eid = data['id']
    pub_pem_incoming = data['public_key']

    current_ttp_pub_pem = ttp_public.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()

    if eid in directory:
        # Re-login with verified matching public key credentials
        if directory[eid]["pub_key_pem"] == pub_pem_incoming:
            logging.info(f"Verified re-authentication session initiated for entity ID: {eid}")
            return jsonify({
                "certificate": directory[eid]["cert"],
                "ttp_pub_key": current_ttp_pub_pem
            }), 200
        else:
            # Identity theft or rogue public key modification threat detected
            logging.warning(f"Malicious key replacement override block triggered for identity: {eid}")
            return jsonify({
                "error": "Entity matching the provided identifier already exists with a different cryptographic key binding!",
                "ttp_pub_key": current_ttp_pub_pem
            }), 400

    # Normal baseline directory entry sequence
    pub_pem_bytes = pub_pem_incoming.encode()
    pub_key_obj = serialization.load_pem_public_key(pub_pem_bytes)
    cert = sign_public_key(eid, pub_key_obj, ttp_private)

    directory[eid] = {
        "pub_key": pub_key_obj,
        "pub_key_pem": pub_pem_incoming,
        "cert": cert.decode()
    }
    logging.info(f"Successfully generated record and signed token certificate for identity: {eid}")
    return jsonify({"certificate": cert.decode(), "ttp_pub_key": current_ttp_pub_pem}), 200


@app.route('/auth_server', methods=['POST'])
def auth_server():
    """@brief Authenticate a server request (verify server identity)."""
    s_id = request.json['server_id']
    if s_id in directory:
        logging.info(f"Server node entity verification processed positive for identity hash: {s_id}.")
        return jsonify({"status": "Server Auth OK", "server_cert": directory[s_id]['cert']})
    logging.warning(f"Failed to match server token records against infrastructure query: {s_id}")
    return jsonify({"error": "Server validation lookup failure"}), 403


@app.route('/generate_session', methods=['POST'])
def generate_session():
    """@brief Generate and distribute an AES-256 session key."""
    data = request.json
    u_id, s_id = data['user_id'], data['server_id']

    session_key = os.urandom(32)
    logging.info(f"Allocating pseudo-random AES session token bounds between mappings: {u_id} <-> {s_id}")

    return jsonify({
        "key_for_user": rsa_encrypt(directory[u_id]['pub_key'], session_key).hex(),
        "key_for_server": rsa_encrypt(directory[s_id]['pub_key'], session_key).hex()
    })


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)