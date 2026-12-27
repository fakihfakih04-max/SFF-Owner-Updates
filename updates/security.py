"""Small dependency-free helpers used by the owner portal and setup."""
import hashlib, hmac, secrets, time, threading, ipaddress
from collections import deque, OrderedDict
def make_password_config(password):
    if len(password)<16 or len(password)>128:
        raise ValueError("Choose an Owner password between 16 and 128 characters.")
    salt=secrets.token_hex(16)
    return {"salt":salt,"hash":hashlib.scrypt(password.encode(),salt=bytes.fromhex(salt),n=16384,r=8,p=1).hex(),"secret":secrets.token_hex(32)}
def check_password(password,cfg):
    if not isinstance(password,str) or len(password)>128: return False
    digest=hashlib.scrypt(password.encode(),salt=bytes.fromhex(cfg["salt"]),n=16384,r=8,p=1).hex()
    return hmac.compare_digest(digest,cfg["hash"])
def forwarded_client(forwarded, fallback):
    value=(forwarded or fallback or "").split(",")[-1].strip()
    try: return str(ipaddress.ip_address(value))
    except ValueError: return "unknown"
def https_forwarded(proto):
    return (proto or "").split(",")[-1].strip().lower()=="https"
class LoginLimiter:
    """Bounded per-client and global login rate, independent of DB."""
    def __init__(self,clock=time.monotonic,window=60,per_client=6,global_limit=30):
        self.clock=clock
        self.window=window
        self.limit=per_client
        self.global_limit=global_limit
        self.all=deque()
        self.clients=OrderedDict()
        self.lock=threading.Lock()
    def allow(self,client):
        now=self.clock(); cutoff=now-self.window
        with self.lock:
            while self.all and self.all[0]<=cutoff: self.all.popleft()
            queue=self.clients.setdefault(client,deque())
            self.clients.move_to_end(client)
            while queue and queue[0]<=cutoff: queue.popleft()
            while len(self.clients)>256: self.clients.popitem(last=False)
            if len(queue)>=self.limit or len(self.all)>=self.global_limit: return False
            queue.append(now); self.all.append(now)
            return True
