import tkinter as tk
from tkinter import messagebox, scrolledtext
import requests
from additional_functions import generate_rsa_keys, rsa_decrypt, encrypt_aes, generate_public_id, verify_certificate
from cryptography.hazmat.primitives import serialization


class ClientApp:
    def __init__(self, root):
        self.root = root
        self.root.title("BSK Klient")
        self.root.geometry("650x700")

        # Inicjalizacja kluczy i ID
        self.priv_key, self.pub_key = generate_rsa_keys()
        self.my_id = generate_public_id("User_01")
        self.session_key = None
        self.ttp_pub_key = None

        # --- Interfejs Graficzny ---
        self.canvas = tk.Canvas(root, width=50, height=50)
        self.led = self.canvas.create_oval(10, 10, 40, 40, fill="red")
        self.canvas.pack(pady=10)

        self.lbl_status = tk.Label(root, text="STATUS: Brak sesji", font=("Arial", 12, "bold"), fg="red")
        self.lbl_status.pack()

        self.btn_auth = tk.Button(root, text="Autoryzacja", command=self.start_session,
                                  bg="#C1CDCD", height=2)
        self.btn_auth.pack(pady=10, fill=tk.X, padx=20)

        tk.Label(root, text="Wybierz usługę:").pack()
        self.service_var = tk.StringVar(root, "Echo Service")
        tk.OptionMenu(root, self.service_var, "Echo Service", "File Transfer", "System Status").pack(pady=5)

        self.entry_msg = tk.Entry(root, width=45, font=("Arial", 10))
        self.entry_msg.pack(pady=5)
        self.entry_msg.insert(0, "Wiadomość testowa")

        self.btn_send = tk.Button(root, text="Wyślij zaszyfrowane dane", command=self.send,
                                  state="disabled", bg="#d1ffd1", height=2)
        self.btn_send.pack(pady=10, fill=tk.X, padx=20)

        # Logi komunikacji
        tk.Label(root, text="Logi komunikacji:").pack(anchor="w", padx=20)
        self.log_area = scrolledtext.ScrolledText(root, width=80, height=18, font=("Consolas", 9), bg="#f0f0f0")
        self.log_area.pack(pady=5, padx=20)

        self.log("System gotowy.")

    def log(self, text):
        self.log_area.insert(tk.END, f"{text}\n")
        self.log_area.see(tk.END)

    def start_session(self):
        try:
            self.log("-" * 60)
            self.log("Inicjalizacja fazy Login")
            self.log(f"ID Klienta: {self.my_id[:20]}")

            # Rejestracja w TTP
            pub_pem = self.pub_key.public_bytes(serialization.Encoding.PEM,
                                                serialization.PublicFormat.SubjectPublicKeyInfo).decode()

            self.log("Wysyłanie klucza publicznego RSA-4096 do TTP")
            reg_resp = requests.post("http://localhost:5000/login",
                                     json={"id": self.my_id, "public_key": pub_pem}).json()

            self.ttp_pub_key = reg_resp['ttp_pub_key']
            self.log("Otrzymano certyfikat od TTP oraz klucz publiczny TTP.")

            # Service Request do Serwera
            self.log("\nŻądanie usługi (Service Request) do Serwera")
            resp = requests.post("http://localhost:5001/service_request",
                                 json={"user_id": self.my_id, "initiate": True}).json()

            if "server_cert" in resp:
                # Weryfikacja certyfikatu serwera
                self.log("Otrzymano certyfikat X.509 serwera. Rozpoczynanie weryfikacji")
                verify_certificate(resp['server_cert'], self.ttp_pub_key)
                self.log("Sukces: Certyfikat Serwera poprawnie zweryfikowany przez podpis TTP.")

                # Final Authentication w TTP (Pobranie klucza sesji)
                self.log("\nPobranie zaszyfrowanego klucza sesji od TTP")
                server_id_hash = generate_public_id("SecureServer_2026")

                keys_resp = requests.post("http://localhost:5000/generate_session",
                                          json={"user_id": self.my_id,
                                                "server_id": server_id_hash}).json()

                self.log("Otrzymano klucze sesji. Deszyfrowanie klucza RSA")
                enc_key_user = bytes.fromhex(keys_resp['key_for_user'])
                self.session_key = rsa_decrypt(self.priv_key, enc_key_user)
                self.log(f"Klucz sesji AES-256 ustawiony pomyślnie.")

                # Przekazanie klucza serwerowi
                self.log("Przekazywanie zaszyfrowanego klucza sesji do Serwera")
                requests.post("http://localhost:5001/service_request",
                              json={"enc_key_server": keys_resp['key_for_server']})

                # Aktualizacja UI
                self.canvas.itemconfig(self.led, fill="green")
                self.lbl_status.config(text="STATUS: Sesja aktywna", fg="green")
                self.btn_send.config(state="normal")

                self.btn_auth.config(state="disabled", text="Zautoryzowano")

                self.log("\nProtokół zakończony sukcesem. Kanał zabezpieczony AES.")
                messagebox.showinfo("Sukces", "Sesja została poprawnie ustawiona.")

        except Exception as e:
            self.log(f"BŁĄD: {str(e)}")
            messagebox.showerror("Błąd", f"Uwierzytelnianie przerwane: {e}")

    def send(self):
        if not self.session_key:
            return

        service = self.service_var.get()
        user_msg = self.entry_msg.get()
        full_payload = f"[{service}] {user_msg}"

        self.log(f"\n[DANE] Wysyłanie żądania do usługi: {service}")

        try:
            # Szyfrowanie AES
            enc_data = encrypt_aes(self.session_key, full_payload)
            self.log(f"Szyfrowanie AES-256... Szyfrogram: {enc_data[:30]}...")

            r = requests.post("http://localhost:5001/service_request", json={"data": enc_data})

            if r.status_code == 200:
                response = r.json().get('response')
                self.log(f"Odpowiedź Serwera: {response}")
            else:
                self.log(f"Błąd Serwera: {r.status_code}")

        except Exception as e:
            self.log(f"Błąd podczas wysyłania: {e}")


if __name__ == "__main__":
    root = tk.Tk()
    app = ClientApp(root)
    root.mainloop()