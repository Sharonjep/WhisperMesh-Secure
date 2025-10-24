import os, json, time, asyncio, secrets, websockets
from typing import Dict, Optional
from utils.crypto import (
    now_ms, server_verify, server_sign, server_new_identity,
    client_verify
)

HOST = os.getenv("WM_HOST", "127.0.0.1")
PORT = int(os.getenv("WM_PORT", "8765"))
SERVER_ID = os.getenv("WM_SERVER_ID", f"srv_{PORT}")

# ----- Load/generate server identity (Ed25519) -----
SRV_SK = os.getenv("WM_SERVER_SK")
SRV_PK = os.getenv("WM_SERVER_PK")
if not (SRV_SK and SRV_PK):
    SRV_SK, SRV_PK = server_new_identity()
    print("[warn] generated transient server identity (not persisted)")

# federation peers config: "ws://url|<peer_pubkey>"
PEERS = [p for p in os.getenv("WM_PEERS","").split(",") if p.strip()]

local_users: Dict[str, websockets.WebSocketServerProtocol] = {}
user_pubkeys: Dict[str, str] = {}
routes: Dict[str, str] = {}
servers: Dict[str, websockets.WebSocketClientProtocol] = {}
server_pubs: Dict[str, str] = {}
seen_route_ids: Dict[str, float] = {}

ROUTE_TTL = 120.0

def prune_seen():
    now = time.time()
    drop = [rid for rid,t in seen_route_ids.items() if now - t > ROUTE_TTL]
    for rid in drop: seen_route_ids.pop(rid,None)

async def send(ws,obj): await ws.send(json.dumps(obj))
async def broadcast(obj, exclude=None):
    msg=json.dumps(obj)
    await asyncio.gather(*[
        ws.send(msg) for uid,ws in local_users.items() if uid!=(exclude or "")
    ], return_exceptions=True)

# ---------- Federation connect ----------
async def connect_peer(cfg:str):
    # format: "ws://host:port|<peerPubKey>"
    if "|" not in cfg:
        print("[peer] bad cfg:",cfg); return
    url, peer_pub = cfg.split("|",1)
    while True:
        try:
            ws = await websockets.connect(url)
            nonce = secrets.token_urlsafe(16)
            hello = {"sid":SERVER_ID,"nonce":nonce,"pub":SRV_PK,"ts":now_ms()}
            await send(ws,{
                "type":"SERVER_HELLO",
                "payload":hello,
                "sig": server_sign(SRV_SK, hello)
            })
            raw = await ws.recv()
            m = json.loads(raw)
            if m.get("type")=="SERVER_HELLO":
                pl = m.get("payload") or {}
                sig2 = m.get("sig")
                if not server_verify(peer_pub,pl,sig2):
                    raise RuntimeError("peer HELLO invalid")
                pid=pl.get("sid"); server_pubs[pid]=peer_pub; servers[pid]=ws
                print(f"[peer] connected {pid}@{url}")
                asyncio.create_task(peer_reader(ws,pid,peer_pub))
                return
        except Exception as e:
            print("[peer] connect fail:",e)
        await asyncio.sleep(3)

async def peer_reader(ws,pid,peer_pub):
    try:
        async for raw in ws:
            try:m=json.loads(raw)
            except:continue
            if m.get("type")=="ROUTE":
                rid=m.get("rid"); prune_seen()
                if not rid or rid in seen_route_ids: continue
                env=m.get("env") or {}; sig=m.get("sig")
                if not server_verify(peer_pub, env, sig): continue
                seen_route_ids[rid]=time.time()
                await handle_env(env, incoming_from=pid)
    finally:
        if servers.get(pid) is ws: del servers[pid]
        print(f"[peer] {pid} down")

async def forward_env(env:dict, dest_sid:str):
    rid=env.get("rid"); 
    if not rid: return
    msg={
        "type":"ROUTE",
        "rid": rid,
        "env": env,
        "sig": server_sign(SRV_SK,env)
    }
    ws=servers.get(dest_sid)
    if ws:
        try: await ws.send(json.dumps(msg))
        except: pass

async def handle_env(env:dict, incoming_from:Optional[str]):
    mtype=env.get("mtype")
    from_uid, to_uid = env.get("from_uid"), env.get("to_uid")
    inner=env.get("inner") or {}
    from_sig=env.get("from_sig")

    cp=user_pubkeys.get(from_uid)
    if cp and not client_verify(cp, inner, from_sig):
        return

    if to_uid in local_users:
        await send(local_users[to_uid],{
            "type":mtype,"from":from_uid,"to":to_uid,
            "payload":inner,"ts":now_ms()
        })
        return

    dest_sid=env.get("route",{}).get("dest_server")
    if dest_sid and dest_sid!=incoming_from and dest_sid in servers:
        await forward_env(env,dest_sid)

# ---------- Clients ----------
async def handle_client(ws, first):
    uid = first.get("uid"); cpub = first.get("cpub")
    if not uid or not cpub:
        await ws.close(); return
    bound = user_pubkeys.get(uid)
    if bound and bound!=cpub:
        await send(ws,{"type":"ERROR","reason":"KEY_MISMATCH"}); await ws.close(); return
    user_pubkeys[uid]=cpub; local_users[uid]=ws; routes[uid]=SERVER_ID
    await broadcast({"type":"ADVERTISE","payload":{"uid":uid}}, exclude=uid)

    try:
        async for raw in ws:
            msg=json.loads(raw)
            t=msg.get("type")
            if t=="LIST":
                users=sorted(set(list(local_users.keys())+list(routes.keys())))
                await send(ws,{"type":"LIST_RESULT","users":users})
            elif t in ("MSG","FILE_START","FILE_CHUNK","FILE_END"):
                to=msg.get("to"); inner=msg.get("payload") or {}
                if not client_verify(cpub,inner,msg.get("from_sig")):
                    await send(ws,{"type":"ERROR","reason":"BAD_SIG"});continue
                rid = msg.get("rid") or secrets.token_urlsafe(12)
                env={
                  "rid":rid,"mtype":t,"from_uid":uid,"to_uid":to,
                  "from_sig":msg.get("from_sig"),"inner":inner,
                  "route":{"dest_server":routes.get(to),"ts":now_ms()}
                }
                if to in local_users:
                    await send(local_users[to],{"type":t,"from":uid,"to":to,"payload":inner,"ts":now_ms()})
                else:
                    ds=routes.get(to)
                    if ds and ds in servers:
                        await forward_env(env,ds)
                    else:
                        await send(ws,{"type":"ERROR","reason":"DEST_UNKNOWN"})
    finally:
        if local_users.get(uid) is ws:
            del local_users[uid]; routes.pop(uid,None)
            await broadcast({"type":"ADVERTISE","payload":{"uid":uid,"offline":True}}, exclude=uid)

async def handle_incoming(ws):
    raw=await ws.recv()
    first=json.loads(raw)
    if first.get("type")=="SERVER_HELLO":
        # must reject unverified peers — but peer auth already handled in connect_peer
        pl,sig = first.get("payload"),first.get("sig")
        peer_pub=pl.get("pub"); pid=pl.get("sid")
        if not (peer_pub and pid and sig): await ws.close();return
        if not server_verify(peer_pub,pl,sig): await ws.close();return
        server_pubs[pid]=peer_pub; servers[pid]=ws
        nonce=pl.get("nonce")
        rsp_pl={"sid":SERVER_ID,"nonce":nonce,"pub":SRV_PK,"ts":now_ms()}
        await send(ws,{"type":"SERVER_HELLO","payload":rsp_pl,"sig":server_sign(SRV_SK,rsp_pl)})
        asyncio.create_task(peer_reader(ws,pid,peer_pub))
        return

    if first.get("type")=="HELLO":
        return await handle_client(ws, first)

    await ws.close()

async def main():
    print(f"[srv] WhisperMesh-S {SERVER_ID} on ws://{HOST}:{PORT}")
    srv = websockets.serve(handle_incoming, HOST, PORT)
    peer_tasks=[asyncio.create_task(connect_peer(cfg)) for cfg in PEERS]
    async with srv:
        await asyncio.gather(asyncio.Future(), *peer_tasks)

if __name__=="__main__":
    asyncio.run(main())
