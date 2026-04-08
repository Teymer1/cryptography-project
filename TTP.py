from flask import Flask, request, jsonify
import os, logging
from additional_functions import generate_rsa_keys, sign_public_key, rsa_encrypt, verify_certificate
from cryptography.hazmat.primitives import serialization

app = Flask(__name__)
logging.basicConfig(filename='/app/logs/ttp.log', level=logging.INFO, format='%(asctime)s - %(message)s')

ttp_private, ttp_public = generate_rsa_keys()
ttp_pub_pem = ttp_public.public_bytes(serialization.Encoding.PEM,
                                      serialization.PublicFormat.SubjectPublicKeyInfo).decode()
directory = {}


@app.route('/login', methods=['POST'])
def login():
    data = request.json
    eid, pub_pem = data['id'], data['public_key'].encode()
    pub_key_obj = serialization.load_pem_public_key(pub_pem)
    cert = sign_public_key(eid, pub_key_obj, ttp_private)
    directory[eid] = {"pub_key": pub_key_obj, "cert": cert.decode()}
    logging.info(f"Zarejestrowano jednostkę: {eid}")
    return jsonify({"certificate": cert.decode(), "ttp_pub_key": ttp_pub_pem})


@app.route('/auth_server', methods=['POST'])
def auth_server():
    # TTP waliduje serwer
    s_id = request.json['server_id']
    if s_id in directory:
        logging.info(f"Serwer {s_id} uwierzytelniony pozytywnie.")
        return jsonify({"status": "Server Auth OK", "server_cert": directory[s_id]['cert']})
    return jsonify({"error": "Błąd walidacji serwera"}), 403


@app.route('/generate_session', methods=['POST'])
def generate_session():
    # Finalna generacja klucza po walidacji użytkownika
    data = request.json
    u_id, s_id = data['user_id'], data['server_id']

    session_key = os.urandom(32)
    logging.info(f"Generowanie klucza sesji dla {u_id} i {s_id}")

    return jsonify({
        "key_for_user": rsa_encrypt(directory[u_id]['pub_key'], session_key).hex(),
        "key_for_server": rsa_encrypt(directory[s_id]['pub_key'], session_key).hex()
    })


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)