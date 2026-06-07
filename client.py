"""@file client.py
@brief GUI client application with TTP/Server authentication and MitM attack simulator.

Provides a Tkinter-based GUI that:
- Authenticates user with TTP and server using X.509 certificates
- Establishes secure AES-256 session key with the server
- Sends encrypted service requests and receives responses
- Includes a button to simulate a Man-in-the-Middle attack against TTP
- Displays real-time status and protocol logs

Runs on the local machine; connects to TTP (port 5000) and Server (port 5001).
"""

import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk
import requests
import threading
from additional_functions import generate_rsa_keys, rsa_decrypt, encrypt_aes, generate_public_id, verify_certificate
from cryptography.hazmat.primitives import serialization


class ClientApp:
    """@brief Main GUI application for secure client-server communication.
    
    Implements authentication flow, session management, service requests,
    and MitM attack simulation. Displays live protocol logs and status.
    """
    def __init__(self, root):
        self.root = root
        self.root.title("Klient & Panel MitM")
        self.root.geometry("800x750")
        self.root.configure(bg="#f5f5f5")

        # Inicjalizacja kluczy i ID klienta
        self.priv_key, self.pub_key = generate_rsa_keys()
        self.my_id = generate_public_id("User_01")
        self.session_key = None
        self.ttp_pub_key = None

        self.client_frame = tk.LabelFrame(root, text=" Panel Kliencka ",
                                          font=("Arial", 10, "bold"), bg="#ffffff", padx=15, pady=15)
        self.client_frame.pack(pady=10, padx=15, fill=tk.X)

        self.attack_frame = tk.LabelFrame(root, text=" Panel Atak Man-in-the-Middle",
                                          font=("Arial", 10, "bold"), bg="#fff0f0", padx=15, pady=15)
        self.attack_frame.pack(pady=10, padx=15, fill=tk.X)

        self.log_frame = tk.Frame(root, bg="#f5f5f5")
        self.log_frame.pack(pady=5, padx=15, fill=tk.BOTH, expand=True)

        self.status_frame = tk.Frame(self.client_frame, bg="#ffffff")
        self.status_frame.pack(anchor="w")

        self.canvas = tk.Canvas(self.status_frame, width=40, height=40, bg="#ffffff", highlightthickness=0)
        self.led = self.canvas.create_oval(5, 5, 30, 30, fill="red")
        self.canvas.pack(side=tk.LEFT)

        self.lbl_status = tk.Label(self.status_frame, text="STATUS: Brak bezpiecznej sesji", font=("Arial", 11, "bold"),
                                   fg="red", bg="#ffffff")
        self.lbl_status.pack(side=tk.LEFT, padx=10)

        self.control_frame = tk.Frame(self.client_frame, bg="#ffffff")
        self.control_frame.pack(fill=tk.X, pady=10)

        self.btn_auth = tk.Button(self.control_frame, text="Uruchom Autoryzację", command=self.start_session,
                                  bg="#C1CDCD", font=("Arial", 10, "bold"), padx=10)
        self.btn_auth.pack(side=tk.LEFT, padx=5)

        tk.Label(self.control_frame, text="Usługa:", bg="#ffffff").pack(side=tk.LEFT, padx=5)
        self.service_var = tk.StringVar(root, "Echo Service")
        self.menu_service = tk.OptionMenu(self.control_frame, self.service_var, "Echo Service", "File Transfer",
                                          "System Status")
        self.menu_service.pack(side=tk.LEFT, padx=5)

        self.entry_msg = tk.Entry(self.control_frame, width=25, font=("Arial", 10))
        self.entry_msg.pack(side=tk.LEFT, padx=5)
        self.entry_msg.insert(0, "Wiadomość testowa")

        self.btn_send = tk.Button(self.control_frame, text="Wyślij dane (AES)", command=self.send, state="disabled",
                                  bg="#d1ffd1", font=("Arial", 10, "bold"), padx=10)
        self.btn_send.pack(side=tk.LEFT, padx=5)

        # ELEMENTY SEKCJI ATAKU
        tk.Label(self.attack_frame,
                 text="Symulacja wstrzyknięcia fałszywego klucza publicznego do bazy TTP pod tożsamość serwera.",
                 bg="#fff0f0", fg="#555555").pack(anchor="w")

        self.btn_attack = tk.Button(self.attack_frame, text="Uruchom Symulację Ataku MitM",
                                    command=self.run_attack_thread, bg="#ffcccc", fg="#cc0000",
                                    font=("Arial", 11, "bold"), height=2)
        self.btn_attack.pack(fill=tk.X, pady=10)

        tk.Label(self.log_frame, text="Zintegrowany Monitor Protokółu / Logi:", font=("Arial", 9, "bold"),
                 bg="#f5f5f5").pack(anchor="w")
        self.log_area = scrolledtext.ScrolledText(self.log_frame, width=95, height=18, font=("Consolas", 9),
                                                  bg="#222222", fg="#00ff00")
        self.log_area.pack(pady=5, fill=tk.BOTH, expand=True)

        self.log("System gotowy do pracy. Kontenery Docker powinny być uruchomione.")

    def log(self, text, prefix=">>> "):
        self.log_area.insert(tk.END, f"{prefix}{text}\n")
        self.log_area.see(tk.END)

    # LOGIKA APLIKACJI KLIENCKIEJ
    def start_session(self):
        """@brief Initiate the full authentication and session-key exchange protocol.
        
        Steps:
        1. Register/login to TTP and receive X.509 certificate.
        2. Request service from Server; verify server's certificate.
        3. Obtain encrypted session key from TTP.
        4. Decrypt session key using RSA private key.
        5. Send session key to Server.
        
        Updates GUI on success; displays error dialog on failure.
        Runs in a background thread to prevent UI freezing.
        """
        def task():
            try:
                self.log("-" * 80)
                self.log("Inicjalizacja fazy Login klienta")
                pub_pem = self.pub_key.public_bytes(serialization.Encoding.PEM,
                                                    serialization.PublicFormat.SubjectPublicKeyInfo).decode()

                self.log("Rejestracja w TTP")

                resp = requests.post("http://localhost:5000/login", json={"id": self.my_id, "public_key": pub_pem})
                reg_resp = resp.json()

                if resp.status_code == 400 and "już istnieje" in reg_resp.get("error", ""):
                    self.log("Użytkownik był już zarejestrowany w TTP. Kontynuacja protokołu")
                    self.ttp_pub_key = reg_resp.get('ttp_pub_key')
                else:
                    self.ttp_pub_key = reg_resp.get('ttp_pub_key')
                    self.log("Otrzymano certyfikat od TTP oraz klucz publiczny TTP.")

                if not self.ttp_pub_key:
                    raise ValueError("Nie udało się pobrać klucza publicznego TTP (Klucz jest None)!")

                self.log("Żądanie usługi (Service Request) kierowane do Serwera")
                resp = requests.post("http://localhost:5001/service_request", json={"user_id": self.my_id, "initiate": True}).json()

                if "server_cert" in resp:
                    self.log("[WALIDACJA X.509] Otrzymano certyfikat serwera. Rozpoczynanie weryfikacji podpisu")
                    verify_certificate(resp['server_cert'], self.ttp_pub_key)
                    self.log("[WALIDACJA X.509] Sukces! Certyfikat zweryfikowany pomyślnie. Serwer jest autentyczny")

                    self.log("Pobieranie zaszyfrowanego klucza sesji od TTP")
                    server_id_hash = generate_public_id("SecureServer_2026")
                    keys_resp = requests.post("http://localhost:5000/generate_session",
                                              json={"user_id": self.my_id, "server_id": server_id_hash}).json()

                    self.log("Deszyfrowanie klucza sesji przy użyciu prywatnego klucza RSA")
                    enc_key_user = bytes.fromhex(keys_resp['key_for_user'])
                    self.session_key = rsa_decrypt(self.priv_key, enc_key_user)
                    self.log("Klucz sesji AES-256 ustanowiony pomyślnie.")

                    self.log("Przekazywanie zaszyfrowanego klucza sesji do Serwera (Redirect)")
                    requests.post("http://localhost:5001/service_request",
                                  json={"user_id": self.my_id, "enc_key_server": keys_resp['key_for_server']})

                    self.root.after(0, self.update_ui_success)
            except Exception as e:
                self.root.after(0, lambda: messagebox.showerror("Błąd", f"Uwierzytelnianie przerwane: {e}"))
                self.log(f"BŁĄD AUTORYZACJI: {str(e)}", "!!! ")

        threading.Thread(target=task).start()

    def update_ui_success(self):
        self.canvas.itemconfig(self.led, fill="green")
        self.lbl_status.config(text="STATUS: Sesja aktywna (Kanał zabezpieczony AES)", fg="green")
        self.btn_send.config(state="normal")
        self.btn_auth.config(state="disabled", text="Zautoryzowano")
        messagebox.showinfo("Sukces", "Protokoł zakończony powodzeniem. Bezpieczna sesja aktywna.")

    def send(self):
        """@brief Send AES-encrypted service request to server.
        
        Encrypts user message and service type using the established session key.
        Sends encrypted payload to server and displays response.
        """
        service = self.service_var.get()
        user_msg = self.entry_msg.get()
        full_payload = f"[{service}] {user_msg}"

        self.log(f"Wysyłanie danych do usługi: {service}")
        try:
            enc_data = encrypt_aes(self.session_key, full_payload)
            self.log(f"Szyfrowanie AES-256. Szyfrogram (hex): {enc_data[:40]}...")

            r = requests.post("http://localhost:5001/service_request", json={"user_id": self.my_id, "data": enc_data})
            if r.status_code == 200:
                self.log(f"Odpowiedź Serwera: {r.json().get('response')}")
            else:
                self.log(f"Błąd Serwera (Status): {r.status_code}", "!!! ")
        except Exception as e:
            self.log(f"Błąd wysyłania: {e}", "!!! ")

    def run_attack_thread(self):
        # Uruchamia atak w osobnym wątku, aby GUI się nie zawiesiło.
        threading.Thread(target=self.simulate_real_mitm).start()

    def simulate_real_mitm(self):
        """@brief Simulate a Man-in-the-Middle attack against TTP.
        
        Attack scenario:
        1. Attacker generates a fake RSA key pair.
        2. Attacker attempts to register the fake public key in TTP using the Server's ID.
        3. If successful, TTP's directory is poisoned; however, the X.509 signature validation
           in the client will detect the forgery and reject the malicious certificate.
        
        This demonstrates the security of X.509-based authentication.
        Runs in a background thread.
        """
        self.log("-" * 80, "[ATAK] ")
        self.log("URUCHOMIENIE SYMULACJI ATAKU MITM", "[ATAK] ")

        try:
            h_priv, h_pub = generate_rsa_keys()
            h_pub_pem = h_pub.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ).decode()

            server_id = generate_public_id("SecureServer_2026")
            payload = {"id": server_id, "public_key": h_pub_pem}

            self.log("Haker próbuje zarejestrować swój klucz publiczny w TTP pod ID legalnego Serwera", "[ATAK] ")
            r = requests.post("http://localhost:5000/login", json=payload)

            if r.status_code == 200:
                self.log("WYNIK: TTP nadpisało klucz serwera fałszywym kluczem hakera!", "[ATAK] ")
                self.log("System pozostaje bezpieczny: Podczas kolejnej próby autoryzacji Klient "
                         "wykryje manipulację przy weryfikacji sygnatury certyfikatu X.509.", "[ATAK] ")

                self.root.after(0, lambda: messagebox.showwarning(
                    "Wynik Testu MitM",
                    "Atak powiódł się na poziomie bazy TTP (nadpisanie klucza).\n\n"
                    "Zabezpieczenie kryptograficzne X.509 zadziała na poziomie Klienta: "
                    "Podpis złośliwego certyfikatu zostanie odrzucony przez aplikację użytkownika!"
                ))
            else:
                self.log(f"TTP odrzuciło próbę nadpisania klucza (Status: {r.status_code})", "[ATAK] ")
                self.root.after(0, lambda: messagebox.showinfo("Wynik Testu MitM",
                                                               "TTP obroniło się przed nadpisaniem klucza."))

        except Exception as e:
            self.log(f"Błąd sieciowy podczas symulacji ataku: {e}", "[ATAK]")
            self.root.after(0, lambda: messagebox.showerror("Błąd połączenia",
                                                            f"Upewnij się, że kontenery Docker działają!\n{e}"))


if __name__ == "__main__":
    root = tk.Tk()
    app = ClientApp(root)
    root.mainloop()