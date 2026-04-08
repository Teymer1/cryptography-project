from flask import Flask, request, jsonify
import requests, logging
from additional_functions import generate_rsa_keys, rsa_decrypt, decrypt_aes, generate_public_id
from cryptography.hazmat.primitives import serialization

app = Flask(__name__)
logging.basicConfig(filename='/app/logs/server.log', level=logging.INFO, format='%(asctime)s - %(message)s')

SERVER_ID = generate_public_id("SecureServer_2026")
priv_key, pub_key = generate_rsa_keys()
session_key = None


@app.route('/service_request', methods=['POST'])
def handle_request():
    global session_key
    data = request.json

    # Przekazanie żądania użytkownika do TTP
    if 'user_id' in data and 'initiate' in data:
        logging.info(f"Otrzymano Service Request od {data['user_id']}. Kontakt z TTP")
        ttp_resp = requests.post("http://ttp:5000/auth_server", json={"server_id": SERVER_ID})

        if ttp_resp.status_code == 200:
            # Przekierowanie do uwierzytelnienia użytkownika
            return jsonify({
                "status": "Server Auth OK",
                "redirect": "User Auth Required",
                "server_cert": ttp_resp.json()['server_cert']
            })

    # Ustanowienie klucza (po tym jak User dogadał się з TTP)
    if 'enc_key_server' in data:
        session_key = rsa_decrypt(priv_key, bytes.fromhex(data['enc_key_server']))
        logging.info("Klucz sesji ustanowiony pomyślnie.")
        return jsonify({"status": "Session Ready"})

    # Wymiana danych
    if session_key and 'data' in data:
        decrypted = decrypt_aes(session_key, data['data'])
        return jsonify({"response": f"Serwer przetworzył: {decrypted}"})

    return jsonify({"error": "Brak autoryzacji"}), 403


if __name__ == '__main__':
    pub_pem = pub_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    requests.post("http://ttp:5000/login", json={"id": SERVER_ID, "public_key": pub_pem})
    app.run(host='0.0.0.0', port=5001)