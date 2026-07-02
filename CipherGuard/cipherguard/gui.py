"""
gui.py
------
CipherGuard main Tkinter application.

Tabs:
  1. Key Management  - generate/inspect RSA keypairs for HR_Admin + 3 Employees
  2. Secure Email     - hybrid RSA+AES email encryption/decryption demo
  3. VPN Tunnel        - handshake + symmetric tunnel simulation
  4. Digital Signature - sign/verify demo (with tamper-test button)
  5. Comparison        - VPN vs Digital Signature analysis
  6. Simulation Log     - live event log + Start/Pause/Stop controls
"""

import threading
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext

from cipherguard import keygen
from cipherguard.email_module import encrypt_email, decrypt_email
from cipherguard.vpn_module import VPNTunnel
from cipherguard.signature_module import sign_message, verify_signature
from cipherguard.comparison import run_performance_benchmark, get_qualitative_comparison, recommend
from cipherguard.logger import log_event, sim_state, get_new_events, clear_events

APP_BG = "#0f1b2b"
PANEL_BG = "#16243a"
ACCENT = "#e0812f"
TEXT_FG = "#f2f2f2"
MONO_FONT = ("Consolas", 10)


class CipherGuardApp:
    def __init__(self, root):
        self.root = root
        self.root.title("CipherGuard - PKE Security Simulation")
        self.root.geometry("1050x720")
        self.root.configure(bg=APP_BG)

        self._last_log_index = 0
        self._active_tunnel = None

        self._build_style()
        self._build_layout()

        # Keys are not auto-generated; user does it from the Key Management tab.
        self._poll_logs()

    # ---------------------------------------------------------------- style
    def _build_style(self):
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("TNotebook", background=APP_BG, borderwidth=0)
        style.configure("TNotebook.Tab", background=PANEL_BG, foreground=TEXT_FG, padding=(14, 8))
        style.map("TNotebook.Tab", background=[("selected", ACCENT)])
        style.configure("TFrame", background=APP_BG)
        style.configure("TLabel", background=APP_BG, foreground=TEXT_FG, font=("Segoe UI", 10))
        style.configure("Header.TLabel", background=APP_BG, foreground=ACCENT, font=("Segoe UI", 14, "bold"))
        style.configure("TButton", padding=6)
        style.configure("TCombobox", padding=4)

    # --------------------------------------------------------------- layout
    def _build_layout(self):
        header = ttk.Label(self.root, text="CipherGuard — Ethical Codebreaking / Sentinel of Secrets",
                            style="Header.TLabel")
        header.pack(pady=(10, 0))

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=10, pady=10)

        self.tab_keys = ttk.Frame(self.notebook)
        self.tab_email = ttk.Frame(self.notebook)
        self.tab_vpn = ttk.Frame(self.notebook)
        self.tab_sig = ttk.Frame(self.notebook)
        self.tab_compare = ttk.Frame(self.notebook)
        self.tab_log = ttk.Frame(self.notebook)

        self.notebook.add(self.tab_keys, text="1. Key Management")
        self.notebook.add(self.tab_email, text="2. Secure Email")
        self.notebook.add(self.tab_vpn, text="3. VPN Tunnel")
        self.notebook.add(self.tab_sig, text="4. Digital Signature")
        self.notebook.add(self.tab_compare, text="5. Comparison")
        self.notebook.add(self.tab_log, text="6. Simulation Log")

        self._build_keys_tab()
        self._build_email_tab()
        self._build_vpn_tab()
        self._build_sig_tab()
        self._build_compare_tab()
        self._build_log_tab()

    # ------------------------------------------------------------ Tab 1
    def _build_keys_tab(self):
        f = self.tab_keys
        ttk.Label(f, text="Identities: HR_Admin (organization authority) + 3 Employees",
                  wraplength=950).pack(anchor="w", padx=10, pady=(10, 4))

        btn_row = ttk.Frame(f)
        btn_row.pack(fill="x", padx=10, pady=6)
        ttk.Button(btn_row, text="Generate All Keys (2048-bit RSA)",
                   command=self._generate_all_keys).pack(side="left", padx=4)
        ttk.Button(btn_row, text="Regenerate (force new keys)",
                   command=lambda: self._generate_all_keys(force=True)).pack(side="left", padx=4)
        ttk.Button(btn_row, text="Refresh Status", command=self._refresh_key_status).pack(side="left", padx=4)

        self.key_status_box = tk.Listbox(f, bg=PANEL_BG, fg=TEXT_FG, font=MONO_FONT, height=8,
                                          selectbackground=ACCENT)
        self.key_status_box.pack(fill="x", padx=10, pady=10)
        self._refresh_key_status()

    def _generate_all_keys(self, force=False):
        keygen.generate_all_identities(force=force)
        self._refresh_key_status()
        messagebox.showinfo("CipherGuard", "Key generation complete. See keys/ folder.")

    def _refresh_key_status(self):
        self.key_status_box.delete(0, tk.END)
        for name in keygen.list_identities():
            status = "READY" if keygen.keys_exist(name) else "MISSING - generate keys first"
            self.key_status_box.insert(tk.END, f"  {name:<12} : {status}")

    def _require_keys(self):
        missing = [n for n in keygen.list_identities() if not keygen.keys_exist(n)]
        if missing:
            messagebox.showwarning("CipherGuard", f"Generate keys first (missing: {', '.join(missing)}).")
            return False
        return True

    # ------------------------------------------------------------ Tab 2
    def _build_email_tab(self):
        f = self.tab_email
        row = ttk.Frame(f)
        row.pack(fill="x", padx=10, pady=10)

        ttk.Label(row, text="Sender:").grid(row=0, column=0, sticky="w")
        self.email_sender = ttk.Combobox(row, values=keygen.list_identities(), state="readonly", width=16)
        self.email_sender.set("HR_Admin")
        self.email_sender.grid(row=0, column=1, padx=6)

        ttk.Label(row, text="Recipient:").grid(row=0, column=2, sticky="w", padx=(20, 0))
        self.email_recipient = ttk.Combobox(row, values=keygen.list_identities(), state="readonly", width=16)
        self.email_recipient.set("Employee1")
        self.email_recipient.grid(row=0, column=3, padx=6)

        ttk.Label(f, text="Message:").pack(anchor="w", padx=10)
        self.email_input = tk.Text(f, height=4, bg=PANEL_BG, fg=TEXT_FG, insertbackground=TEXT_FG)
        self.email_input.pack(fill="x", padx=10, pady=4)
        self.email_input.insert("1.0", "Quarterly salary review is attached. Please confirm receipt.")

        btns = ttk.Frame(f)
        btns.pack(fill="x", padx=10, pady=6)
        ttk.Button(btns, text="Encrypt & Send", command=self._email_encrypt).pack(side="left", padx=4)
        ttk.Button(btns, text="Decrypt as Recipient", command=self._email_decrypt).pack(side="left", padx=4)

        ttk.Label(f, text="Ciphertext (RSA-wrapped AES key + AES-GCM body):").pack(anchor="w", padx=10)
        self.email_cipher_view = tk.Text(f, height=4, bg="#0a1220", fg="#7fdb7f", font=MONO_FONT)
        self.email_cipher_view.pack(fill="x", padx=10, pady=4)

        ttk.Label(f, text="Decrypted output:").pack(anchor="w", padx=10)
        self.email_plain_view = tk.Text(f, height=4, bg="#0a1220", fg="#f2f2f2", font=MONO_FONT)
        self.email_plain_view.pack(fill="x", padx=10, pady=4)

        self._email_envelope = None

    def _email_encrypt(self):
        if not self._require_keys():
            return
        sender = self.email_sender.get()
        recipient = self.email_recipient.get()
        if sender == recipient:
            messagebox.showwarning("CipherGuard", "Sender and recipient must differ.")
            return
        message = self.email_input.get("1.0", tk.END).strip()
        recipient_pub = keygen.load_public_key(recipient)
        envelope = encrypt_email(message, recipient_pub, sender, recipient)
        self._email_envelope = envelope
        self.email_cipher_view.delete("1.0", tk.END)
        self.email_cipher_view.insert("1.0", envelope["ciphertext"].hex()[:400] + " ...")
        self.email_plain_view.delete("1.0", tk.END)

    def _email_decrypt(self):
        if not self._email_envelope:
            messagebox.showwarning("CipherGuard", "Encrypt a message first.")
            return
        recipient = self._email_envelope["recipient"]
        recipient_priv = keygen.load_private_key(recipient)
        try:
            plaintext = decrypt_email(self._email_envelope, recipient_priv)
            self.email_plain_view.delete("1.0", tk.END)
            self.email_plain_view.insert("1.0", plaintext)
        except Exception as e:
            messagebox.showerror("CipherGuard", f"Decryption failed: {e}")

    # ------------------------------------------------------------ Tab 3
    def _build_vpn_tab(self):
        f = self.tab_vpn
        row = ttk.Frame(f)
        row.pack(fill="x", padx=10, pady=10)

        ttk.Label(row, text="Client:").grid(row=0, column=0, sticky="w")
        self.vpn_client = ttk.Combobox(row, values=["Employee1", "Employee2", "Employee3"],
                                        state="readonly", width=16)
        self.vpn_client.set("Employee1")
        self.vpn_client.grid(row=0, column=1, padx=6)

        ttk.Label(row, text="Server (Gateway):").grid(row=0, column=2, sticky="w", padx=(20, 0))
        self.vpn_server = ttk.Combobox(row, values=["HR_Admin"], state="readonly", width=16)
        self.vpn_server.set("HR_Admin")
        self.vpn_server.grid(row=0, column=3, padx=6)

        btns = ttk.Frame(f)
        btns.pack(fill="x", padx=10, pady=6)
        ttk.Button(btns, text="1) Run Handshake", command=self._vpn_handshake).pack(side="left", padx=4)
        ttk.Button(btns, text="2) Send Packet Through Tunnel", command=self._vpn_send).pack(side="left", padx=4)
        ttk.Button(btns, text="3) Close Tunnel", command=self._vpn_close).pack(side="left", padx=4)

        ttk.Label(f, text="Packet payload to send once tunnel is up:").pack(anchor="w", padx=10)
        self.vpn_payload = tk.Entry(f, bg=PANEL_BG, fg=TEXT_FG, insertbackground=TEXT_FG)
        self.vpn_payload.insert(0, "GET /payroll-portal/dashboard HTTP/1.1")
        self.vpn_payload.pack(fill="x", padx=10, pady=4)

        ttk.Label(f, text="Tunnel status / last decrypted packet:").pack(anchor="w", padx=10)
        self.vpn_status = tk.Text(f, height=5, bg="#0a1220", fg="#7fdb7f", font=MONO_FONT)
        self.vpn_status.pack(fill="x", padx=10, pady=4)

        ttk.Label(f, text="(Detailed step-by-step handshake log appears in the 'Simulation Log' tab.)",
                  font=("Segoe UI", 8, "italic")).pack(anchor="w", padx=10)

    def _vpn_handshake(self):
        if not self._require_keys():
            return
        client = self.vpn_client.get()
        server = self.vpn_server.get()
        server_pub = keygen.load_public_key(server)
        server_priv = keygen.load_private_key(server)

        tunnel = VPNTunnel()
        wrapped_key = tunnel.handshake(client, server, server_pub)
        # simulate server unwrapping (validates it actually works end-to-end)
        unwrapped = tunnel.unwrap_key_on_server(wrapped_key, server_priv)
        assert unwrapped == tunnel.session_key
        self._active_tunnel = tunnel

        self.vpn_status.delete("1.0", tk.END)
        self.vpn_status.insert("1.0", f"Tunnel ESTABLISHED: {client} <-> {server}\n"
                                       f"Session key (hex, first 16 bytes): {tunnel.session_key.hex()[:32]}...")

    def _vpn_send(self):
        if not self._active_tunnel or not self._active_tunnel.established:
            messagebox.showwarning("CipherGuard", "Run the handshake first.")
            return
        payload = self.vpn_payload.get()
        packet = self._active_tunnel.send_packet(payload)
        received = self._active_tunnel.receive_packet(packet)
        self.vpn_status.delete("1.0", tk.END)
        self.vpn_status.insert("1.0", f"Sent (ciphertext hex): {packet['ciphertext'].hex()[:80]}...\n"
                                       f"Received & decrypted at server: {received}")

    def _vpn_close(self):
        if self._active_tunnel:
            self._active_tunnel.close()
            self._active_tunnel = None
            self.vpn_status.delete("1.0", tk.END)
            self.vpn_status.insert("1.0", "Tunnel closed.")

    # ------------------------------------------------------------ Tab 4
    def _build_sig_tab(self):
        f = self.tab_sig
        row = ttk.Frame(f)
        row.pack(fill="x", padx=10, pady=10)

        ttk.Label(row, text="Signer:").grid(row=0, column=0, sticky="w")
        self.sig_signer = ttk.Combobox(row, values=keygen.list_identities(), state="readonly", width=16)
        self.sig_signer.set("HR_Admin")
        self.sig_signer.grid(row=0, column=1, padx=6)

        ttk.Label(row, text="Verifier:").grid(row=0, column=2, sticky="w", padx=(20, 0))
        self.sig_verifier = ttk.Combobox(row, values=keygen.list_identities(), state="readonly", width=16)
        self.sig_verifier.set("Employee1")
        self.sig_verifier.grid(row=0, column=3, padx=6)

        ttk.Label(f, text="Document / message to sign:").pack(anchor="w", padx=10)
        self.sig_input = tk.Text(f, height=3, bg=PANEL_BG, fg=TEXT_FG, insertbackground=TEXT_FG)
        self.sig_input.pack(fill="x", padx=10, pady=4)
        self.sig_input.insert("1.0", "Approved: Employee1 bonus payment of $2,500 for Q2.")

        btns = ttk.Frame(f)
        btns.pack(fill="x", padx=10, pady=6)
        ttk.Button(btns, text="Sign as Signer", command=self._sig_sign).pack(side="left", padx=4)
        ttk.Button(btns, text="Verify as Verifier", command=self._sig_verify).pack(side="left", padx=4)
        ttk.Button(btns, text="Tamper Test (flip a char, then verify)",
                   command=self._sig_tamper_test).pack(side="left", padx=4)

        self.sig_result = tk.Text(f, height=6, bg="#0a1220", fg="#7fdb7f", font=MONO_FONT)
        self.sig_result.pack(fill="x", padx=10, pady=6)

        self._signature = None
        self._signed_message = None

    def _sig_sign(self):
        if not self._require_keys():
            return
        signer = self.sig_signer.get()
        message = self.sig_input.get("1.0", tk.END).strip()
        priv = keygen.load_private_key(signer)
        self._signature = sign_message(message, priv, signer)
        self._signed_message = message
        self.sig_result.delete("1.0", tk.END)
        self.sig_result.insert("1.0", f"Signed by {signer}.\nSignature (hex, truncated): "
                                       f"{self._signature.hex()[:120]}...")

    def _sig_verify(self, tampered_message=None):
        if not self._signature:
            messagebox.showwarning("CipherGuard", "Sign a message first.")
            return
        signer = self.sig_signer.get()
        verifier = self.sig_verifier.get()
        pub = keygen.load_public_key(signer)
        message_to_check = tampered_message if tampered_message is not None else self._signed_message
        valid = verify_signature(message_to_check, self._signature, pub, signer, verifier)
        self.sig_result.delete("1.0", tk.END)
        outcome = "VALID ✔ — integrity & authenticity confirmed" if valid else "INVALID ✘ — tampering or wrong key detected"
        self.sig_result.insert("1.0", f"Verification by {verifier} of {signer}'s signature: {outcome}")

    def _sig_tamper_test(self):
        if not self._signed_message:
            messagebox.showwarning("CipherGuard", "Sign a message first.")
            return
        tampered = self._signed_message[:-1] + ("!" if not self._signed_message.endswith("!") else "?")
        self._sig_verify(tampered_message=tampered)

    # ------------------------------------------------------------ Tab 5
    def _build_compare_tab(self):
        f = self.tab_compare
        ttk.Button(f, text="Run Benchmark + Comparison",
                   command=self._run_comparison).pack(anchor="w", padx=10, pady=10)

        self.compare_output = scrolledtext.ScrolledText(f, height=28, bg="#0a1220", fg="#f2f2f2", font=MONO_FONT)
        self.compare_output.pack(fill="both", expand=True, padx=10, pady=10)

    def _run_comparison(self):
        if not self._require_keys():
            return
        priv = keygen.load_private_key("HR_Admin")
        pub = keygen.load_public_key("HR_Admin")
        sample = "This is a representative payload used purely for timing measurement."

        results = run_performance_benchmark(priv, pub, sample, iterations=20)
        table = get_qualitative_comparison()
        rec = recommend(results)

        self.compare_output.delete("1.0", tk.END)
        self.compare_output.insert(tk.END, "=== PERFORMANCE BENCHMARK (avg of 20 runs) ===\n")
        self.compare_output.insert(tk.END, f"  RSA-OAEP key wrap  : {results['rsa_encrypt_ms']} ms\n")
        self.compare_output.insert(tk.END, f"  AES-256-GCM encrypt: {results['aes_encrypt_ms']} ms\n")
        self.compare_output.insert(tk.END, f"  RSA-PSS sign       : {results['rsa_sign_ms']} ms\n")
        self.compare_output.insert(tk.END, f"  RSA-PSS verify     : {results['rsa_verify_ms']} ms\n\n")

        self.compare_output.insert(tk.END, "=== QUALITATIVE COMPARISON: VPN vs DIGITAL SIGNATURE ===\n")
        for metric, vpn_val, sig_val in table:
            self.compare_output.insert(tk.END, f"  {metric:<22} | VPN: {vpn_val}\n")
            self.compare_output.insert(tk.END, f"  {'':<22} | Signature: {sig_val}\n\n")

        self.compare_output.insert(tk.END, "=== RECOMMENDATION ===\n")
        self.compare_output.insert(tk.END, rec + "\n")

    # ------------------------------------------------------------ Tab 6
    def _build_log_tab(self):
        f = self.tab_log
        btns = ttk.Frame(f)
        btns.pack(fill="x", padx=10, pady=10)
        ttk.Button(btns, text="Start Simulation", command=self._sim_start).pack(side="left", padx=4)
        ttk.Button(btns, text="Pause", command=self._sim_pause).pack(side="left", padx=4)
        ttk.Button(btns, text="Resume", command=self._sim_resume).pack(side="left", padx=4)
        ttk.Button(btns, text="Stop", command=self._sim_stop).pack(side="left", padx=4)
        ttk.Button(btns, text="Clear Log", command=self._sim_clear).pack(side="left", padx=4)

        self.sim_state_label = ttk.Label(f, text="State: STOPPED")
        self.sim_state_label.pack(anchor="w", padx=10)

        self.log_view = scrolledtext.ScrolledText(f, height=28, bg="#0a1220", fg="#7fdb7f", font=MONO_FONT)
        self.log_view.pack(fill="both", expand=True, padx=10, pady=10)

    def _sim_start(self):
        sim_state.start()
        log_event("SYSTEM", "Simulation STARTED by user.")
        self._update_sim_label()

    def _sim_pause(self):
        sim_state.pause()
        log_event("SYSTEM", "Simulation PAUSED by user.")
        self._update_sim_label()

    def _sim_resume(self):
        sim_state.resume()
        log_event("SYSTEM", "Simulation RESUMED by user.")
        self._update_sim_label()

    def _sim_stop(self):
        sim_state.stop()
        log_event("SYSTEM", "Simulation STOPPED by user.")
        self._update_sim_label()

    def _sim_clear(self):
        clear_events()
        self._last_log_index = 0
        self.log_view.delete("1.0", tk.END)

    def _update_sim_label(self):
        if not sim_state.running:
            text = "STOPPED"
        elif sim_state.paused:
            text = "PAUSED"
        else:
            text = "RUNNING"
        self.sim_state_label.config(text=f"State: {text}")

    def _poll_logs(self):
        new_events, new_index = get_new_events(self._last_log_index)
        if new_events:
            for line in new_events:
                self.log_view.insert(tk.END, line + "\n")
            self.log_view.see(tk.END)
            self._last_log_index = new_index
        self.root.after(400, self._poll_logs)


def launch():
    log_event("SYSTEM", "CipherGuard application launched.")
    root = tk.Tk()
    app = CipherGuardApp(root)
    root.mainloop()
