# WhisperMesh Secure

WhisperMesh Secure is a federated, end-to-end authenticated messaging system built as a **security-hardened redesign** of the original WhisperMesh prototype.  
It removes all intentional bypasses/backdoors, enforces mandatory cryptographic verification, and prevents filesystem attacks — while still supporting multi-server federation.

---

## ✦ Key Security Guarantees

| Threat | Mitigation |
|--------|------------|
| Message spoofing | Every message is Ed25519-signed and verified |
| Server forgery | Federation handshake is cryptographically verified |
| MITM on routes | No unsigned ROUTE frames are ever accepted |
| Downgrade / plaintext injection | Plaintext frames are rejected by client & server |
| Path traversal in file transfer | `_safe_filename()` blocks unsafe names |
| Tampered files | Final `sha256` is verified before saving |
| Hidden backdoors | All bypass flags (e.g. TRUST_MAGIC) are removed |

---

## ✦ Architecture Overview

The system consists of authenticated Clients communicating through one or more federated Servers:

- Each **Client** has a permanent Ed25519 identity key pair and signs all payloads  
- Each **Server** has its own identity and verifies all federation peers before linking  
- Servers route messages only if envelopes are cryptographically valid  
- Clients verify before render — no frame is trusted blindly  


---

## ✦ How It Works (Execution Flow)

1) Client connects and announces `{uid, cpub}` using a signed HELLO frame  
2) Server binds UID → public key permanently (cannot be replaced without proof)  
3) Messages are signed with Ed25519 before sending  
4) Local server verifies signature before routing  
5) If recipient is remote, message is wrapped in a signed `ROUTE` envelope  
6) Federated server verifies again before delivering to client  
7) Client renders message only after signature verification  
8) Files are sent in signed chunks and fully verified by SHA-256  
9) Plaintext frames are rejected everywhere — no downgrade is allowed  

---

## ✦ How to Run (Servers & Clients)

### 1) Setup environment

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt


python3 server.py

ws://127.0.0.1:8765


WM_HOST=127.0.0.1 WM_PORT=9876 \
WM_PEERS="ws://127.0.0.1:8765|<SERVER_A_PUBLIC_KEY>" \
python3 server.py


python3 client.py --uid alice


cmd> list
cmd> msg <UID> hello
cmd> sendfile <UID> ./example.txt


python3 client_gui_secure.py



## ✦ License

MIT — free for research, teaching and security review.

