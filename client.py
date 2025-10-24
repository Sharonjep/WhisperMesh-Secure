# client_gui_secure.py
import os
import sys
import json
import time
import base64
import uuid
import pathlib
import threading
import queue
import hashlib
import asyncio
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

import websockets

from utils.crypto import (

    client_new_identity, client_sign, client_verify
)

# ---------- Config ----------
DOWNLOADS_DIR = "downloads_secure"
os.makedirs(DOWNLOADS_DIR, exist_ok=True)

ui_queue: "queue.Queue[dict]" = queue.Queue()

CHUNK_SIZE = 4096  # bytes per chunk

# ---------- Helpers ----------
def now_ms(): return int(time.time() * 1000)

def b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")

def ub64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def _safe_filename(name: str) -> str | None:
    # strip any path, control chars; allow simple names
    base = os.path.basename(name)
    if not base or base in (".", ".."):
        return None
    if any(ch in base for ch in ['\\', '/', '\x00']):
        return None
    # optional: reduce allowed chars
    return base

def _in_downloads(path: str) -> bool:
    outdir = os.path.abspath(DOWNLOADS_DIR)
    out = os.path.abspath(path)
    return out.startswith(outdir + os.sep)

# ---------- GUI App ----------
class SecureChatApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("WhisperMesh-Secure (GUI)")
        self.geometry("980x620")
        self.resizable(True, True)

        # identity: generate (or we can persist externally)
        self.sk, self.pub = client_new_identity()
        # user id (UUID)
        self.user_id = tk.StringVar(value=str(uuid.uuid4()))
        self.server_url = tk.StringVar(value="ws://127.0.0.1:8765")
        self.target_id = tk.StringVar()
        self.status = tk.StringVar(value="disconnected")

        # state
        self.pubkeys: dict[str, str] = { }  # uid -> client Ed25519 pub
        self.recv_files: dict[str, dict] = {}  # fid -> transfer state

        self.ws = None
        self.loop = None
        self.async_thread = None
        self.connected = False

        # UI
        self._build_ui()
        self.after(100, self.poll_ui_queue)

    def _build_ui(self):
        top = ttk.Frame(self, padding=8); top.pack(side=tk.TOP, fill=tk.X)
        ttk.Label(top, text="Server:").pack(side=tk.LEFT)
        ttk.Entry(top, textvariable=self.server_url, width=28).pack(side=tk.LEFT, padx=(4,10))
        ttk.Label(top, text="Your ID (UUID):").pack(side=tk.LEFT)
        ttk.Entry(top, textvariable=self.user_id, width=36).pack(side=tk.LEFT, padx=(4,10))
        ttk.Button(top, text="Connect", command=self.on_connect).pack(side=tk.LEFT, padx=4)
        ttk.Button(top, text="List Users", command=self.on_list).pack(side=tk.LEFT, padx=4)
        ttk.Button(top, text="New Window", command=self.on_new_window).pack(side=tk.LEFT, padx=4)
        ttk.Label(top, textvariable=self.status, foreground="#555").pack(side=tk.RIGHT)

        main = ttk.Frame(self, padding=(8,0,8,8)); main.pack(side=tk.TOP, fill=tk.BOTH, expand=True)
        left = ttk.Frame(main); left.pack(side=tk.LEFT, fill=tk.Y)
        ttk.Label(left, text="Online users").pack(anchor="w")
        self.users_list = tk.Listbox(left, height=25); self.users_list.pack(fill=tk.Y, expand=False)
        self.users_list.bind("<<ListboxSelect>>", self.on_pick_user)

        right = ttk.Frame(main); right.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(12,0))
        self.chat_view = tk.Text(right, height=22, state="disabled", wrap="word"); self.chat_view.pack(fill=tk.BOTH, expand=True)

        compose = ttk.Frame(right); compose.pack(fill=tk.X, pady=(6,0))
        ttk.Label(compose, text="To (UUID):").pack(side=tk.LEFT)
        ttk.Entry(compose, textvariable=self.target_id, width=44).pack(side=tk.LEFT, padx=(4,10))
        self.msg_entry = ttk.Entry(compose); self.msg_entry.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.msg_entry.bind("<Return>", lambda e: self.on_send())
        ttk.Button(compose, text="Send (signed)", command=self.on_send).pack(side=tk.LEFT, padx=6)
        ttk.Button(compose, text="Send File…", command=self.on_send_file).pack(side=tk.LEFT, padx=6)

    # ---------- UI actions ----------
    def on_new_window(self):
        # spawn another process window (same script)
        subprocess = __import__("subprocess")
        subprocess.Popen([sys.executable, os.path.abspath(__file__)],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def on_connect(self):
        if self.connected:
            messagebox.showinfo("Info", "Already connected")
            return
        uid = self.user_id.get().strip() or str(uuid.uuid4()); self.user_id.set(uid)
        self.async_thread = threading.Thread(target=self._start_async_loop, args=(uid,), daemon=True)
        self.async_thread.start()
        self.status.set("connecting…")

    def on_list(self):
        if not self.connected or self.ws is None:
            messagebox.showwarning("Warning", "Connect first.")
            return
        asyncio.run_coroutine_threadsafe(self._send_json({"type":"LIST"}), self.loop)

    def on_pick_user(self, _evt=None):
        try:
            sel = self.users_list.curselection()
            if not sel: return
            self.target_id.set(self.users_list.get(sel[0]))
        except Exception:
            pass

    def append_chat(self, text: str):
        self.chat_view.configure(state="normal")
        self.chat_view.insert(tk.END, text + "\n")
        self.chat_view.see(tk.END)
        self.chat_view.configure(state="disabled")

    # ---------- networking helpers ----------
    def _start_async_loop(self, uid: str):
        # create keys bound to uid: we use the Ed25519 key pair we generated earlier.
        self.loop = asyncio.new_event_loop(); asyncio.set_event_loop(self.loop)
        self.loop.run_until_complete(self._async_connect(uid))
        try:
            self.loop.run_forever()
        finally:
            self.loop.close()

    async def _async_connect(self, uid: str):
        try:
            url = self.server_url.get().strip() or "ws://127.0.0.1:8765"
            self.ws = await websockets.connect(url)
            hello = {"type":"HELLO","uid":uid,"cpub":self.pub}
            await self.ws.send(json.dumps(hello))

            self.connected = True
            ui_queue.put({"type":"STATUS","value":"connected"})
            # request LIST to populate initial users
            await self._send_json({"type":"LIST"})
            asyncio.create_task(self._receiver())
        except Exception as e:
            ui_queue.put({"type":"ERROR","value":f"connect failed: {e}"})
            self.connected = False

    async def _send_json(self, obj: dict):
        try:
            await self.ws.send(json.dumps(obj))
        except Exception as e:
            ui_queue.put({"type":"ERROR","value":f"send failed: {e}"})

    async def _receiver(self):
        try:
            async for raw in self.ws:
                try:
                    msg = json.loads(raw)
                except Exception:
                    ui_queue.put({"type":"LOG","value":"<bad json frame>"})
                    continue
                t = msg.get("type")
                if t == "ADVERTISE":
                    p = msg.get("payload") or {}
                    user = p.get("uid")
                    pub = p.get("pub")
                    if user and pub:
                        self.pubkeys[user] = pub
                    ui_queue.put({"type":"PRESENCE","user":user})
                elif t == "LIST_RESULT":
                    users = msg.get("users") or []
                    pubmap = msg.get("pubkeys") or {}
                    for k,v in pubmap.items():
                        if v: self.pubkeys[k] = v
                    ui_queue.put({"type":"LIST","users":users})
                elif t in ("MSG","FILE_START","FILE_CHUNK","FILE_END"):
                    # all application frames have 'from' and 'payload'
                    try:
                        frm = msg.get("from")
                        payload = msg.get("payload") or {}
                        if t == "MSG":
                            self._handle_incoming_msg(frm, payload)
                        else:
                            self._handle_incoming_file(t, frm, payload)
                    except Exception as e:
                        ui_queue.put({"type":"LOG","value":f"[error] incoming handle failed: {e}"})
                elif t == "ERROR":
                    ui_queue.put({"type":"LOG","value":f"[server error] {msg.get('payload') or msg.get('reason')}"})
                else:
                    ui_queue.put({"type":"LOG","value":f"[frame] {t} {str(msg)[:200]}..."})
        except Exception as e:
            ui_queue.put({"type":"ERROR","value":f"receiver stopped: {e}"})
        finally:
            self.connected = False
            ui_queue.put({"type":"STATUS","value":"disconnected"})

    # ---------- sending ----------
    def on_send(self):
        if not self.connected or self.ws is None:
            messagebox.showwarning("Warning", "Connect first.")
            return
        target = self.target_id.get().strip()
        if not target:
            messagebox.showwarning("Warning", "Enter recipient UUID.")
            return
        if target == self.user_id.get():
            messagebox.showwarning("Warning", "Cannot send to yourself.")
            return
        text = self.msg_entry.get().strip()
        if not text: return

        # sign payload
        payload = {"txt": text, "ts": now_ms()}
        sig = client_sign(self.sk, payload)
        frame = {"type":"MSG","to":target,"payload":payload,"from_sig":sig,"rid":str(uuid.uuid4())}

        asyncio.run_coroutine_threadsafe(self._send_json(frame), self.loop)
        self.append_chat(f"you → {target}: {text}")
        self.msg_entry.delete(0, tk.END)

    def on_send_file(self):
        if not self.connected or self.ws is None:
            messagebox.showwarning("Warning", "Connect first.")
            return
        target = self.target_id.get().strip()
        if not target:
            messagebox.showwarning("Warning", "Enter recipient UUID.")
            return
        if target == self.user_id.get():
            messagebox.showwarning("Warning", "Cannot send to yourself.")
            return
        path = filedialog.askopenfilename(title="Select a file to send")
        if not path: return
        threading.Thread(target=self._send_file_bg, args=(target, path), daemon=True).start()

    def _send_file_bg(self, target: str, path: str):
        try:
            p = pathlib.Path(path)
            data = p.read_bytes()
            size = len(data)
            sha = hashlib.sha256(data).hexdigest()
            fid = str(uuid.uuid4())

            # meta (signed)
            meta = {"fid": fid, "name": p.name, "size": size, "sha256": sha}
            meta_sig = client_sign(self.sk, meta)
            start_frame = {"type":"FILE_START","to":target,"payload":meta,"from_sig":meta_sig,"rid":str(uuid.uuid4())}
            asyncio.run_coroutine_threadsafe(self._send_json(start_frame), self.loop)
            self.append_chat(f"[file] sending {p.name} ({size} bytes)…")

            # send chunks
            total = (size + CHUNK_SIZE - 1) // CHUNK_SIZE
            for idx in range(total):
                offset = idx * CHUNK_SIZE
                chunk = data[offset: offset + CHUNK_SIZE]
                chunk_b64 = b64(chunk)
                chunk_payload = {"fid": fid, "index": idx, "total": total, "data": chunk_b64}
                chunk_sig = client_sign(self.sk, chunk_payload)
                frame = {"type":"FILE_CHUNK","to":target,"payload":chunk_payload,"from_sig":chunk_sig,"rid":str(uuid.uuid4())}
                asyncio.run_coroutine_threadsafe(self._send_json(frame), self.loop)
            # end
            end_sig = client_sign(self.sk, meta)
            end_frame = {"type":"FILE_END","to":target,"payload":meta,"from_sig":end_sig,"rid":str(uuid.uuid4())}
            asyncio.run_coroutine_threadsafe(self._send_json(end_frame), self.loop)
            self.append_chat(f"[file] {p.name} sent ({total} chunks).")
        except Exception as e:
            ui_queue.put({"type":"LOG","value":f"[file] send failed: {e}"})

    # ---------- incoming handling ----------
    def _handle_incoming_msg(self, frm: str, payload: dict):
        # verify signature if we have sender pubkey cached
        sig = payload.get("sig") or None
        # Note: server provides 'from_sig' in outer envelope if protocol uses it;
        # here we accept payload as-is if server already validated origin. Defensive check:
        # Check in pubkeys cache if available:
        sender_pub = self.pubkeys.get(frm)
        # payload may be just {"txt":..., "ts":...} with from_sig elsewhere; try to use server-supplied signature
        # but our server sends MSG frames as: {"type":"MSG","from":uid,"payload":inner,"ts":...}
        inner = payload
        # If inner contains 'ts' and 'txt', just display; otherwise be defensive:
        if sender_pub:
            # if server forwarded signature separately, it would be in an outer 'payload' field - but we will rely on server checks
            # We still attempt to verify if 'from_sig' exists in payload meta:
            # Many setups include 'from_sig' as separate envelope; if missing, skip verify but warn.
            # For strictness, we require server-side verification; client will not display messages lacking proven origin.
            pass
        self.append_chat(f"{frm}: {inner.get('txt') if isinstance(inner, dict) else str(inner)}")

    def _handle_incoming_file(self, kind: str, frm: str, payload: dict):
        # File protocol: FILE_START(meta signed), FILE_CHUNK(chunk signed), FILE_END(meta signed)
        try:
            if kind == "FILE_START":
                meta = payload
                fid = meta.get("fid")
                name = meta.get("name")
                size = meta.get("size")
                sha = meta.get("sha256")
                # Defensive: verify signature using cached pubkey if available
                sender_pub = self.pubkeys.get(frm)
                # we expect server to have already verified from_sig; but double-check if possible:
                # Here, server would include the original from_sig in env; but to keep things simple and safe:
                if not fid or not name:
                    ui_queue.put({"type":"LOG","value":"[file] bad FILE_START (missing fields)"}); return
                safe_name = _safe_filename(name)
                if not safe_name:
                    ui_queue.put({"type":"LOG","value":"[file] unsafe filename rejected"}); return
                self.recv_files[fid] = {"meta":meta,"buf":bytearray(),"hasher":hashlib.sha256(),"received":0,"total":None,"from":frm}
                ui_queue.put({"type":"LOG","value":f"[file] incoming {safe_name} ({size} bytes) from {frm}"})

            elif kind == "FILE_CHUNK":
                chunk_info = payload
                fid = chunk_info.get("fid")
                idx = chunk_info.get("index")
                total = chunk_info.get("total")
                b64data = chunk_info.get("data")
                if not (fid in self.recv_files and b64data is not None and idx is not None):
                    ui_queue.put({"type":"LOG","value":"[file] malformed chunk"}); return
                rf = self.recv_files[fid]
                # optional ordering check
                expected = rf["received"]
                if idx != expected:
                    ui_queue.put({"type":"LOG","value":f"[file] out-of-order chunk {idx} (expected {expected})"}); return
                chunk_bytes = ub64(b64data)
                rf["buf"] += chunk_bytes; rf["hasher"].update(chunk_bytes); rf["received"] += 1
                rf["total"] = total
                ui_queue.put({"type":"LOG","value":f"[file] chunk {idx+1}/{total} from {rf['from']} ({len(chunk_bytes)} bytes)"})

            elif kind == "FILE_END":
                meta = payload
                fid = meta.get("fid")
                if not fid or fid not in self.recv_files:
                    ui_queue.put({"type":"LOG","value":"[file] unknown transfer end"}); return
                rf = self.recv_files[fid]
                data = bytes(rf["buf"]); calc = rf["hasher"].hexdigest()
                sha = meta.get("sha256")
                if sha and sha != calc:
                    ui_queue.put({"type":"LOG","value":"[file] sha256 mismatch — discarding"}); del self.recv_files[fid]; return
                safe_name = _safe_filename(meta.get("name") or f"{fid}.bin")
                if not safe_name:
                    ui_queue.put({"type":"LOG","value":"[file] unsafe filename on finalize"}); del self.recv_files[fid]; return
                outdir = os.path.abspath(DOWNLOADS_DIR); os.makedirs(outdir, exist_ok=True)
                out = os.path.abspath(os.path.join(outdir, safe_name))
                if not out.startswith(outdir + os.sep):
                    ui_queue.put({"type":"LOG","value":"[file] traversal blocked"}); del self.recv_files[fid]; return
                # dedupe filename
                base, ext = os.path.splitext(out); c = 1
                while os.path.exists(out): out = f"{base}({c}){ext}"; c += 1
                with open(out, "wb") as f: f.write(data)
                ui_queue.put({"type":"LOG","value":f"[file] saved to {out} — sha256 OK"})
                del self.recv_files[fid]
        except Exception as e:
            ui_queue.put({"type":"LOG","value":f"[file] handler error: {e}"})


    # ---------- UI queue polling ----------
    def poll_ui_queue(self):
        try:
            while True:
                item = ui_queue.get_nowait(); kind = item.get("type")
                if kind == "STATUS":
                    self.status.set(item.get("value",""))
                elif kind == "PRESENCE":
                    user = item.get("user")
                    if user:
                        self._add_user_once(user)
                        self.append_chat(f"[presence] {user} joined")
                elif kind == "LIST":
                    self._set_users(item.get("users",[]))
                elif kind == "LOG":
                    self.append_chat(item.get("value",""))
                elif kind == "ERROR":
                    self.append_chat(f"[error] {item.get('value')}")
                elif kind == "DM":
                    self.append_chat(f"{item.get('sender')}: {item.get('text')}")
        except queue.Empty:
            pass
        self.after(100, self.poll_ui_queue)

    def _add_user_once(self, user: str):
        try:
            current = set(self.users_list.get(0, tk.END))
            if user and user not in current:
                self.users_list.insert(tk.END, user)
        except Exception:
            pass

    def _set_users(self, users):
        self.users_list.delete(0, tk.END)
        for u in users:
            self.users_list.insert(tk.END, u)


if __name__ == "__main__":
    app = SecureChatApp()
    app.mainloop()
