"""Signed Owner web-app releases. No ERP, database, credentials or service bootstrap changes."""
import ast,base64,hashlib,hmac,io,json,os,pathlib,re,shutil,time,urllib.request,urllib.parse,zipfile
from datetime import datetime
from common import ROOT,atomic_json,read_json
PRODUCT="SFF-OWNER-ONLINE"
FILES=("owner.py","security.py","pin_store.py","app_icon_180.png","app_icon_192.png","app_icon_512.png")
LIMIT=8*1024*1024
CONFIG="update-config.json"; STATE="update-state.json"; STATUS="update-status.json"
JOURNAL="update-journal.json"; BACKUP="update-backup"; TRIGGER="update-check-now.json"
SHA256_DER=bytes.fromhex("3031300d060960864801650304020105000420")
def canonical(obj):return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("utf-8")
def sha(data):return hashlib.sha256(data).hexdigest()
def b64(s):return base64.b64decode(s,validate=True)
def key_parts(key):
    n=int.from_bytes(b64(key["modulus"]),"big");e=int.from_bytes(b64(key["exponent"]),"big")
    if n.bit_length()<3072 or n.bit_length()>4096 or e!=65537:raise ValueError("Invalid publisher RSA key.")
    return n,e
def fingerprint(key):
    key_parts(key);return sha(canonical({"modulus":key["modulus"],"exponent":key["exponent"]}))[:32]
def verify_signature(manifest,signature,key):
    # Strict RSASSA-PKCS1-v1_5 SHA-256 encoding, fixed 3072–4096-bit RSA.
    n,e=key_parts(key);length=(n.bit_length()+7)//8
    raw=b64(signature)
    if len(raw)!=length or int.from_bytes(raw,"big")>=n:return False
    expected=SHA256_DER+hashlib.sha256(canonical(manifest)).digest()
    padding=length-len(expected)-3
    if padding<8:return False
    encoded=b"\x00\x01"+b"\xff"*padding+b"\x00"+expected
    return hmac.compare_digest(pow(int.from_bytes(raw,"big"),e,n).to_bytes(length,"big"),encoded)
def validate_feed(url):
    p=urllib.parse.urlsplit(url)
    if p.scheme!="https" or p.netloc!="raw.githubusercontent.com" or p.query or p.fragment:
        raise ValueError("Use an HTTPS raw.githubusercontent.com release.json URL.")
    if not re.fullmatch(r"/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+/release\.json",p.path) or any(x in (".","..","") for x in p.path.split("/")[1:]):
        raise ValueError("Invalid GitHub raw release feed path.")
    return url
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):raise ValueError("Update feed redirect refused.")
def download(url,limit):
    opener=urllib.request.build_opener(NoRedirect())
    req=urllib.request.Request(url,headers={"User-Agent":"SFF-Owner-AutoUpdate/1","Cache-Control":"no-cache"})
    with opener.open(req,timeout=12) as r:
        data=r.read(limit+1)
    if len(data)>limit:raise ValueError("Update download exceeds size limit.")
    return data
def status(root,message,**fields):
    atomic_json(root/STATUS,{"message":message,"updated":time.time(),**fields})
def check(root=ROOT,fetch=download):
    config=read_json(root/CONFIG,{}) or {}
    if not config.get("enabled"):return None
    feed=validate_feed(config["feed"])
    envelope=json.loads(fetch(feed,64*1024))
    if set(envelope)!={"manifest","signature"}:raise ValueError("Invalid release envelope.")
    m=envelope["manifest"]
    if not verify_signature(m,envelope["signature"],config["public_key"]):raise ValueError("Release signature rejected.")
    if m.get("schema")!=1 or m.get("product")!=PRODUCT or type(m.get("build")) is not int or not 1<=m["build"]<=999999999:
        raise ValueError("Invalid release metadata.")
    if not isinstance(m.get("version"),str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,40}",m["version"]):raise ValueError("Invalid release version.")
    state=read_json(root/STATE,{}) or {}
    if m["build"]<=max(state.get("build",0),state.get("failed_build",0)):
        status(root,"No newer signed release.",build=state.get("build",0));return None
    artifact=f"sff-owner-build-{m['build']}.zip"
    if m.get("artifact")!=artifact or type(m.get("size")) is not int or not 1<=m["size"]<=LIMIT:raise ValueError("Invalid release artifact.")
    if set(m.get("files",{}))!=set(FILES):raise ValueError("Release file allowlist mismatch.")
    raw=fetch(feed.rsplit("/",1)[0]+"/"+artifact,LIMIT)
    if len(raw)!=m["size"] or sha(raw)!=m["sha256"]:raise ValueError("Release archive checksum rejected.")
    payload={}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos=z.infolist()
        if len(infos)!=len(FILES) or {i.filename for i in infos}!=set(FILES):raise ValueError("Unsafe ZIP member.")
        if sum(i.file_size for i in infos)>LIMIT:raise ValueError("Expanded update exceeds size limit.")
        for i in infos:
            if i.is_dir() or ((i.external_attr>>16)&0o170000)==0o120000:raise ValueError("Unsafe ZIP entry.")
            data=z.read(i)
            if sha(data)!=m["files"][i.filename]:raise ValueError("Release member checksum rejected.")
            if i.filename.endswith(".py"):compile(data,i.filename,"exec")
            else:
                # Validate declared PNG dimensions without executing external software.
                import struct
                side=int(i.filename.split("_")[-1].split(".")[0])
                if data[:8]!=b"\x89PNG\r\n\x1a\n" or len(data)<24 or struct.unpack(">II",data[16:24])!=(side,side):raise ValueError("Invalid app icon.")
            payload[i.filename]=data
    status(root,"Signed update verified.",build=m["build"],version=m["version"])
    return m,payload
def replace(path,data):
    tmp=path.with_name(path.name+".sff-update-tmp")
    try:
        tmp.write_bytes(data)
        os.replace(tmp,path)
    finally:tmp.unlink(missing_ok=True)
def clear_cache(root):
    pycache=root/"__pycache__"
    for name in FILES:
        if name.endswith(".py") and pycache.is_dir():
            for p in pycache.glob(pathlib.Path(name).stem+".*.pyc"):p.unlink(missing_ok=True)
def stage(root,m,payload):
    if (root/JOURNAL).exists():raise RuntimeError("An update is already pending.")
    if set(payload)!=set(FILES):raise ValueError("Invalid payload.")
    backup=root/BACKUP
    if backup.exists():shutil.rmtree(backup)
    backup.mkdir()
    before={}
    for name in FILES:
        data=(root/name).read_bytes();replace(backup/name,data);before[name]=sha(data)
    journal={"build":m["build"],"version":m["version"],"before":before,"after":m["files"]}
    atomic_json(root/JOURNAL,journal)
    try:
        for name in FILES:replace(root/name,payload[name])
        clear_cache(root)
    except BaseException:
        rollback(root);raise
    status(root,"Installing signed update.",build=m["build"])
def rollback(root):
    j=read_json(root/JOURNAL)
    if not j:return
    backup=root/BACKUP
    # Verify all backup bytes BEFORE restoring any of them.
    data={name:(backup/name).read_bytes() for name in FILES}
    if any(sha(data[n])!=j["before"][n] for n in FILES):raise RuntimeError("Update backup damaged; manual repair required.")
    for name in FILES:replace(root/name,data[name])
    clear_cache(root)
    state=read_json(root/STATE,{}) or {};state["failed_build"]=max(state.get("failed_build",0),j["build"])
    atomic_json(root/STATE,state)
    (root/JOURNAL).unlink()
    status(root,"Update rolled back; original app restored.",build=state.get("build",0),failed_build=j["build"])
def commit(root):
    j=read_json(root/JOURNAL)
    if not j:raise RuntimeError("No pending update.")
    if any(sha((root/n).read_bytes())!=j["after"][n] for n in FILES):raise RuntimeError("Installed file checksum mismatch.")
    atomic_json(root/STATE,{"build":j["build"],"version":j["version"],"installed":time.time()})
    (root/JOURNAL).unlink()
    status(root,"Update installed.",build=j["build"],version=j["version"])
def recover(root):
    j=read_json(root/JOURNAL)
    if not j:return
    state=read_json(root/STATE,{}) or {}
    if state.get("build")==j["build"] and all(sha((root/n).read_bytes())==j["after"][n] for n in FILES):
        (root/JOURNAL).unlink();return
    rollback(root)
def due(root,last,now=None):
    cfg=read_json(root/CONFIG,{}) or {}
    if not cfg.get("enabled"):return False
    if (root/TRIGGER).exists():
        (root/TRIGGER).unlink();return True
    now=datetime.now() if now is None else now
    return now.hour==int(cfg.get("hour",3)) and time.monotonic()-last>=600
