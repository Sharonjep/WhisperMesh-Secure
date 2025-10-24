# utils/crypto.py
import os, json, time, secrets, base64, hashlib
from dataclasses import dataclass
from typing import Tuple
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

B64 = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")
UB64 = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def now_ms() -> int: return int(time.time() * 1000)

def canonical(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode()

# --------- Server identity keys (Ed25519) ----------
def server_new_identity() -> Tuple[str, str]:
    sk = Ed25519PrivateKey.generate()
    pk = sk.public_key()
    return B64(sk.private_bytes_raw()), B64(pk.public_bytes_raw())

def server_sign(sk_b64: str, obj: dict) -> str:
    sk = Ed25519PrivateKey.from_private_bytes(UB64(sk_b64))
    sig = sk.sign(canonical(obj))
    return B64(sig)

def server_verify(pk_b64: str, obj: dict, sig_b64: str) -> bool:
    try:
        pk = Ed25519PublicKey.from_public_bytes(UB64(pk_b64))
        pk.verify(UB64(sig_b64), canonical(obj))
        return True
    except Exception:
        return False

# --------- Ephemeral session (X25519 + AES-GCM) ----------
@dataclass
class Session:
    k_enc: bytes
    k_dec: bytes

def ecdh_derive(a_priv_b64: str, b_pub_b64: str) -> bytes:
    a_priv = X25519PrivateKey.from_private_bytes(UB64(a_priv_b64))
    b_pub = X25519PublicKey.from_public_bytes(UB64(b_pub_b64))
    shared = a_priv.exchange(b_pub)
    return hashlib.sha256(shared).digest()

def new_x25519_keypair() -> Tuple[str, str]:
    sk = X25519PrivateKey.generate()
    pk = sk.public_key()
    return B64(sk.private_bytes_raw()), B64(pk.public_bytes_raw())

def kdf_split(root: bytes) -> Tuple[bytes, bytes]:
    # derive two independent AEAD keys (enc/dec)
    h = hashlib.sha512(root).digest()
    return h[:32], h[32:64]

def aead_encrypt(key: bytes, aad: dict, plaintext: bytes) -> dict:
    aes = AESGCM(key)
    nonce = secrets.token_bytes(12)
    ct = aes.encrypt(nonce, plaintext, canonical(aad))
    return {"nonce": B64(nonce), "ct": B64(ct)}

def aead_decrypt(key: bytes, aad: dict, blob: dict) -> bytes:
    aes = AESGCM(key)
    return aes.decrypt(UB64(blob["nonce"]), UB64(blob["ct"]), canonical(aad))

# --------- Message signing (Ed25519) for clients ----------
def client_new_identity() -> Tuple[str, str]:
    sk = Ed25519PrivateKey.generate()
    pk = sk.public_key()
    return B64(sk.private_bytes_raw()), B64(pk.public_bytes_raw())

def client_sign(sk_b64: str, obj: dict) -> str:
    sk = Ed25519PrivateKey.from_private_bytes(UB64(sk_b64))
    return B64(sk.sign(canonical(obj)))

def client_verify(pk_b64: str, obj: dict, sig_b64: str) -> bool:
    try:
        pk = Ed25519PublicKey.from_public_bytes(UB64(pk_b64))
        pk.verify(UB64(sig_b64), canonical(obj))
        return True
    except Exception:
        return False
