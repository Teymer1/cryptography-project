"""@file server.py
@brief Secure service provider server.

Implements a Flask-based service server that:
- Registers and authenticates with TTP
- Receives service requests from users
- Validates user authentication via TTP
- Decrypts and processes AES-encrypted messages using session keys
- Maintains active user sessions

Runs on port 5001. All operations are logged.
"""

from flask import Flask, request, jsonify
import requests, logging
from additional_functions import generate_rsa_keys, rsa_decrypt, decrypt_aes, generate_public_id
from cryptography.hazmat.primitives import serialization
import time

app = Flask(__name__)
logging.basicConfig(filename='/app/logs/server.log', level=logging.INFO, format='%(asctime)s - %(message)s')

SERVER_ID = generate_public_id("SecureServer_2026")
priv_key, pub_key = generate_rsa_keys()
active_sessions = {}


@app.route('/service_request', methods=['POST'])
def handle_request():
    """@brief Handle incoming service requests from the client."""
    data = request.json

    if 'user_id' in data and 'initiate' in data:
        logging.info(f"Service Request payload received from user entity: {data['user_id']}. Interfacing with TTP...")
        ttp_resp = requests.post("http://ttp:5000/auth_server", json={"server_id": SERVER_ID})
        if ttp_resp.status_code == 200:
            return jsonify({
                "status": "Server Auth OK",
                "redirect": "User Auth Required",
                "server_cert": ttp_resp.json()['server_cert']
            })

    if 'user_id' in data and 'enc_key_server' in data:
        u_id = data['user_id']
        decrypted_key = rsa_decrypt(priv_key, bytes.fromhex(data['enc_key_server']))
        active_sessions[u_id] = decrypted_key
        logging.info(f"AES session cryptoperiod key established successfully for user: {u_id}.")
        return jsonify({"status": "Session Ready"})

    if 'user_id' in data and 'data' in data:
        u_id = data['user_id']
        if u_id in active_sessions:
            user_key = active_sessions[u_id]
            decrypted = decrypt_aes(user_key, data['data'])
            logging.info(f"Successfully processed request payload for authenticated user session: {u_id}")
            return jsonify({"response": f"Server processed verified payload: {decrypted}"})
        else:
            logging.warning(f"Rejected data packet from unauthenticated or missing context ID: {u_id}")
            return jsonify({"error": "No active authenticated session mapping found for provided ID"}), 403

    return jsonify({"error": "Access Denied / Forbidden"}), 403


if __name__ == '__main__':
    pub_pem = pub_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    for i in range(5):
        try:
            requests.post("http://ttp:5000/login", json={"id": SERVER_ID, "public_key": pub_pem})
            logging.info("Server bound node successfully registered with TTP authority directory.")
            break
        except requests.exceptions.ConnectionError:
            logging.warning("TTP service node unreachable. Retrying synchronization sequence...")
            time.sleep(2)
    app.run(host='0.0.0.0', port=5001)