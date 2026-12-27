"""Local, persistent phone-browser enrollment and PIN verification.
No public reset or enrollment generation. Tokens are high-entropy, never stored raw.
"""
import pathlib,os,time,secrets,hashlib,hmac,json,re
from contextlib import contextmanager
ROOT=pathlib.Path(__file__).resolve().parent
STATE="owner_pin.json"
TOKEN_RE=re.compile(r"[A-Za-z0-9_-]{32,64}\Z")
PIN_RE=re.compile(r"[0-9]{4}\Z")
DEVICE_TTL=30*86400
INVITE_TTL=15*60
MAX_ATTEMPTS=5
MAX_DEVICES=20
def valid_pin(pin):return isinstance(pin,str) and PIN_RE.fullmatch(pin) is not None
def token_digest(token):
    if not isinstance(token,str) or not TOKEN_RE.fullmatch(token):return None
    return hashlib.sha256(token.encode("ascii")).hexdigest()
def _new_hash(pin,salt):return hashlib.scrypt(pin.encode("ascii"),salt=bytes.fromhex(salt),n=16384,r=8,p=1).hex()
def _matches(pin,s):
    return valid_pin(pin) and hmac.compare_digest(_new_hash(pin,s["salt"]),s["hash"])
@contextmanager
def _lock(root):
    p=root/"owner-pin.lock"
    f=open(p,"a+b")
    if f.seek(0,2)==0:f.write(b"0");f.flush()
    until=time.monotonic()+5
    try:
        while True:
            try:
                f.seek(0)
                if os.name=="nt":
                    import msvcrt
                    msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
                else:
                    import fcntl
                    fcntl.flock(f.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic()>=until:raise RuntimeError("PIN settings are busy.")
                time.sleep(.05)
        yield
    finally:
        f.close()
def _read(root):
    path=root/STATE
    try:s=json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:return None
    # Corrupt state fails closed, never silently falls back to a weaker flow.
    if not isinstance(s,dict) or s.get("version")!=1 or not all(k in s for k in ("epoch","salt","hash","devices","invites")):raise RuntimeError("PIN settings are invalid.")
    if not isinstance(s["devices"],dict) or not isinstance(s["invites"],dict):raise RuntimeError("PIN settings are invalid.")
    return s
def _write(root,s):
    p=root/STATE
    tmp=root/(STATE+"."+secrets.token_hex(6)+".tmp")
    try:
        tmp.write_text(json.dumps(s,ensure_ascii=False,indent=2),encoding="utf-8")
        os.replace(tmp,p)
    finally:tmp.unlink(missing_ok=True)
def _purge(s,now):
    for key in ("devices","invites"):
        s[key]={k:v for k,v in s[key].items() if v["expires"]>now}
def enabled(root=ROOT):
    # Existence is enough to prevent remote password fallback, including corrupt state.
    return (root/STATE).exists()
def set_pin(pin,root=ROOT):
    if not valid_pin(pin):raise ValueError("Enter exactly four digits (0–9).")
    with _lock(root):
        prev=_read(root)
        salt=secrets.token_hex(16)
        s={"version":1,"epoch":secrets.token_hex(16),"salt":salt,"hash":_new_hash(pin,salt),"devices":prev["devices"] if prev else {},"invites":{}}
        _purge(s,time.time())
        for v in s["devices"].values():v["fails"]=0
        _write(root,s)
def create_invite(label,root=ROOT,now=None):
    now=time.time() if now is None else now
    with _lock(root):
        s=_read(root)
        if s is None:raise RuntimeError("Set the 4-digit PIN first.")
        _purge(s,now)
        if len(s["devices"])>=MAX_DEVICES:raise RuntimeError("Remove an old device before adding another.")
        # Keep just one pending invitation. A new one invalidates the old one.
        token=secrets.token_urlsafe(24)
        s["invites"]={token_digest(token):{"label":str(label).strip()[:50] or "Owner phone","expires":now+INVITE_TTL,"fails":0}}
        _write(root,s)
        return token
def paired(token,root=ROOT,now=None):
    now=time.time() if now is None else now
    key=token_digest(token)
    if not key:return False
    with _lock(root):
        s=_read(root)
        return bool(s and key in s["devices"] and s["devices"][key]["expires"]>now)
def activate(invite,pin,root=ROOT,now=None):
    now=time.time() if now is None else now
    key=token_digest(invite)
    if not key:return None
    with _lock(root):
        s=_read(root)
        if not s:return None
        _purge(s,now)
        row=s["invites"].get(key)
        if not row:return None
        if not _matches(pin,s):
            row["fails"]+=1
            if row["fails"]>=MAX_ATTEMPTS:s["invites"].pop(key,None)
            _write(root,s);return None
        if len(s["devices"])>=MAX_DEVICES:return None
        token=secrets.token_urlsafe(32);digest=token_digest(token)
        s["devices"][digest]={"label":row["label"],"created":now,"expires":now+DEVICE_TTL,"fails":0}
        del s["invites"][key]
        _write(root,s)
        return token,digest,s["epoch"]
def authenticate(token,pin,root=ROOT,now=None):
    now=time.time() if now is None else now
    key=token_digest(token)
    if not key:return None
    with _lock(root):
        s=_read(root)
        if not s:return None
        _purge(s,now)
        row=s["devices"].get(key)
        if not row:return None
        if not _matches(pin,s):
            row["fails"]+=1
            if row["fails"]>=MAX_ATTEMPTS:s["devices"].pop(key,None)
            _write(root,s);return None
        row["fails"]=0
        # Rolling expiry only after correct PIN; stolen cookie alone cannot extend it.
        row["expires"]=now+DEVICE_TTL
        _write(root,s);return key,s["epoch"]
def session_valid(token,device,epoch,root=ROOT,now=None):
    now=time.time() if now is None else now
    key=token_digest(token)
    if not key or not isinstance(device,str) or not hmac.compare_digest(key,device):return False
    with _lock(root):
        s=_read(root)
        return bool(s and isinstance(epoch,str) and hmac.compare_digest(s["epoch"],epoch) and key in s["devices"] and s["devices"][key]["expires"]>now)
def list_devices(root=ROOT,now=None):
    now=time.time() if now is None else now
    with _lock(root):
        s=_read(root)
        if not s:return []
        return [(key,v["label"],v["expires"]) for key,v in s["devices"].items() if v["expires"]>now]
def revoke(device=None,root=ROOT):
    with _lock(root):
        s=_read(root)
        if not s:return
        if device is None:s["devices"]={};s["invites"]={}
        else:s["devices"].pop(device,None)
        _write(root,s)
