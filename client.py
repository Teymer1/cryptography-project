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
        self.root.title("SCS Client & MitM Panel")
        self.root.geometry("800x750")
        self.root.configure(bg="#f5f5f5")

        # Key and client ID initialization
        self.priv_key, self.pub_key = generate_rsa_keys()
        self.my_id = generate_public_id("User_01")
        self.session_key = None
        self.ttp_pub_key = None

        self.client_frame = tk.LabelFrame(root, text=" Client Application Panel ",
                                          font=("Arial", 10, "bold"), bg="#ffffff", padx=15, pady=15)
        self.client_frame.pack(pady=10, padx=15, fill=tk.X)

        self.attack_frame = tk.LabelFrame(root, text=" Man-in-the-Middle Attack Simulation Panel ",
                                          font=("Arial", 10, "bold"), bg="#fff0f0", padx=15, pady=15)
        self.attack_frame.pack(pady=10, padx=15, fill=tk.X)

        self.log_frame = tk.Frame(root, bg="#f5f5f5")
        self.log_frame.pack(pady=5, padx=15, fill=tk.BOTH, expand=True)

        self.status_frame = tk.Frame(self.client_frame, bg="#ffffff")
        self.status_frame.pack(anchor="w")

        self.canvas = tk.Canvas(self.status_frame, width=40, height=40, bg="#ffffff", highlightthickness=0)
        self.led = self.canvas.create_oval(5, 5, 30, 30, fill="red")
        self.canvas.pack(side=tk.LEFT)

        self.lbl_status = tk.Label(self.status_frame, text="STATUS: No secure session established", font=("Arial", 11, "bold"),
                                   fg="red", bg="#ffffff")
        self.lbl_status.pack(side=tk.LEFT, padx=10)

        self.control_frame = tk.Frame(self.client_frame, bg="#ffffff")
        self.control_frame.pack(fill=tk.X, pady=10)

        self.btn_auth = tk.Button(self.control_frame, text="Run Authentication", command=self.start_session,
                                  bg="#C1CDCD", font=("Arial", 10, "bold"), padx=10)
        self.btn_auth.pack(side=tk.LEFT, padx=5)

        tk.Label(self.control_frame, text="Service:", bg="#ffffff").pack(side=tk.LEFT, padx=5)
        self.service_var = tk.StringVar(root, "Echo Service")
        self.menu_service = tk.OptionMenu(self.control_frame, self.service_var, "Echo Service", "File Transfer",
                                          "System Status")
        self.menu_service.pack(side=tk.LEFT, padx=5)

        self.entry_msg = tk.Entry(self.control_frame, width=25, font=("Arial", 10))
        self.entry_msg.pack(side=tk.LEFT, padx=5)
        self.entry_msg.insert(0, "Test payload message")

        self.btn_send = tk.Button(self.control_frame, text="Send Data (AES)", command=self.send, state="disabled",
                                  bg="#d1ffd1", font=("Arial", 10, "bold"), padx=10)
        self.btn_send.pack(side=tk.LEFT, padx=5)

        # ATTACK SECTION ELEMENTS
        tk.Label(self.attack_frame,
                 text="Simulation of injecting a rogue public key into the TTP database bound to the server's identity.",
                 bg="#fff0f0", fg="#555555").pack(anchor="w")

        self.btn_attack = tk.Button(self.attack_frame, text="Ulaunch MitM Attack Simulation",
                                    command=self.run_attack_thread, bg="#ffcccc", fg="#cc0000",
                                    font=("Arial", 11, "bold"), height=2)
        self.btn_attack.pack(fill=tk.X, pady=10)

        tk.Label(self.log_frame, text="Integrated Protocol Monitor / Live Logs:", font=("Arial", 9, "bold"),
                 bg="#f5f5f5").pack(anchor="w")
        self.log_area = scrolledtext.ScrolledText(self.log_frame, width=95, height=18, font=("Consolas", 9),
                                                  bg="#222222", fg="#00ff00")
        self.log_area.pack(pady=5, fill=tk.BOTH, expand=True)

        self.log("System ready. Docker containers should be running.")

    def log(self, text, prefix=">>> "):
        self.log_area.insert(tk.END, f"{prefix}{text}\n")
        self.log_area.see(tk.END)

    # CLIENT APPLICATION LOGIC
    def start_session(self):
        """@brief Initiate the full authentication and session-key exchange protocol."""
        def task():
            try:
                self.log("-" * 80)
                self.log("Initializing client Login phase...")
                pub_pem = self.pub_key.public_bytes(serialization.Encoding.PEM,
                                                    serialization.PublicFormat.SubjectPublicKeyInfo).decode()

                self.log("Registering entity with TTP...")

                resp = requests.post("http://localhost:5000/login", json={"id": self.my_id, "public_key": pub_pem})
                reg_resp = resp.json()

                if resp.status_code == 400 and "already exists" in reg_resp.get("error", ""):
                    self.log("User was already registered in TTP. Continuing protocol...")
                    self.ttp_pub_key = reg_resp.get('ttp_pub_key')
                else:
                    self.ttp_pub_key = reg_resp.get('ttp_pub_key')
                    self.log("Received identity confirmation and TTP root public key.")

                if not self.ttp_pub_key:
                    raise ValueError("Failed to retrieve TTP public key (Key object is None)!")

                self.log("Dispatching Service Request to the Application Server...")
                resp = requests.post("http://localhost:5001/service_request", json={"user_id": self.my_id, "initiate": True}).json()

                if "server_cert" in resp:
                    self.log("[X.509 VALIDATION] Server certificate received. Verification sequence started...")
                    verify_certificate(resp['server_cert'], self.ttp_pub_key)
                    self.log("[X.509 VALIDATION] Success! Server certificate validated via TTP root signature.")

                    self.log("Requesting encrypted session keys from TTP...")
                    server_id_hash = generate_public_id("SecureServer_2026")
                    keys_resp = requests.post("http://localhost:5000/generate_session",
                                              json={"user_id": self.my_id, "server_id": server_id_hash}).json()

                    self.log("Decrypting session key via local RSA private key...")
                    enc_key_user = bytes.fromhex(keys_resp['key_for_user'])
                    self.session_key = rsa_decrypt(self.priv_key, enc_key_user)
                    self.log("AES-256 session key established successfully.")

                    self.log("Redirecting encrypted session key metadata to the Server...")
                    requests.post("http://localhost:5001/service_request",
                                  json={"user_id": self.my_id, "enc_key_server": keys_resp['key_for_server']})

                    self.root.after(0, self.update_ui_success)
            except Exception as e:
                self.root.after(0, lambda: messagebox.showerror("Error", f"Authentication aborted: {e}"))
                self.log(f"AUTHENTICATION ERROR: {str(e)}", "!!! ")

        threading.Thread(target=task).start()

    def update_ui_success(self):
        self.canvas.itemconfig(self.led, fill="green")
        self.lbl_status.config(text="STATUS: Active Session (Channel protected via AES-256)", fg="green")
        self.btn_send.config(state="normal")
        self.btn_auth.config(state="disabled", text="Authenticated")
        messagebox.showinfo("Success", "Protocol sequence finalized. Secure session activated.")

    def send(self):
        """@brief Send AES-encrypted service request to server."""
        service = self.service_var.get()
        user_msg = self.entry_msg.get()
        full_payload = f"[{service}] {user_msg}"

        self.log(f"Transmitting data packet to service: {service}")
        try:
            enc_data = encrypt_aes(self.session_key, full_payload)
            self.log(f"Applying AES-256 encryption. Ciphertext (hex): {enc_data[:40]}...")

            r = requests.post("http://localhost:5001/service_request", json={"user_id": self.my_id, "data": enc_data})
            if r.status_code == 200:
                self.log(f"Server Response: {r.json().get('response')}")
            else:
                self.log(f"Server Processing Error (Status Code): {r.status_code}", "!!! ")
        except Exception as e:
            self.log(f"Transmission failure: {e}", "!!! ")

    def run_attack_thread(self):
        threading.Thread(target=self.simulate_real_mitm).start()

    def simulate_real_mitm(self):
        """@brief Simulate a Man-in-the-Middle attack against TTP."""
        self.log("-" * 80, "[ATTACK] ")
        self.log("LAUNCHING ACTIVE MAN-IN-THE-MIDDLE ATTACK SIMULATION", "[ATTACK] ")

        try:
            h_priv, h_pub = generate_rsa_keys()
            h_pub_pem = h_pub.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ).decode()

            server_id = generate_public_id("SecureServer_2026")
            payload = {"id": server_id, "public_key": h_pub_pem}

            self.log("Attacker attempts malicious public key registration under target Server ID...", "[ATTACK] ")
            r = requests.post("http://localhost:5000/login", json=payload)

            if r.status_code == 200:
                self.log("OUTCOME: TTP directory poisoned with fake attacker public key!", "[ATTACK] ")
                self.log("System remains secure: During the next handshake, the Client "
                         "will detect alteration via X.509 signature verification mismatch.", "[ATTACK] ")

                self.root.after(0, lambda: messagebox.showwarning(
                    "MitM Simulation Outcome",
                    "Key injection succeeded at the database tier (TTP registry modified).\n\n"
                    "X.509 architectural guardrails will trigger at the Client interface: "
                    "The forged certificate signature verification will fail, dropping the link!"
                ))
            else:
                self.log(f"TTP defensive guardrails rejected the key overwrite request (Status: {r.status_code})", "[ATTACK] ")
                self.root.after(0, lambda: messagebox.showinfo("MitM Simulation Outcome",
                                                               "TTP successfully blocked the server key replacement attempt."))

        except Exception as e:
            self.log(f"Network error encountered during attack simulation: {e}", "[ATTACK]")
            self.root.after(0, lambda: messagebox.showerror("Connection Error",
                                                            f"Ensure Docker application nodes are up and reachable!\n{e}"))


if __name__ == "__main__":
    root = tk.Tk()
    app = ClientApp(root)
    root.mainloop()