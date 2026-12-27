import ctypes, ctypes.wintypes as w, os, sys, pathlib, json, base64, subprocess, socket, re, urllib.request, time, shutil
ROOT=pathlib.Path(os.environ["SFF_OWNER_ROOT"]) if os.environ.get("SFF_OWNER_ROOT") else pathlib.Path(os.environ.get("LOCALAPPDATA",str(pathlib.Path.home())))/"SFF Owner Online"
NO_WINDOW=0x08000000 if os.name=="nt" else 0
SETTINGS=ROOT/"settings.json"
STATUS=ROOT/"status.json"
CONTROL=ROOT/"control.json"
def atomic_json(p,data):
    p=pathlib.Path(p)
    tmp=p.with_name(p.name+"."+str(os.getpid())+".tmp")
    tmp.write_text(json.dumps(data,ensure_ascii=False,indent=2),encoding="utf-8")
    os.replace(tmp,p)
def read_json(p,default=None):
    try:return json.loads(pathlib.Path(p).read_text(encoding="utf-8"))
    except (OSError,ValueError):return default
class BLOB(ctypes.Structure):
    _fields_=[("cbData",w.DWORD),("pbData",ctypes.POINTER(ctypes.c_ubyte))]
def _dpapi(data,encrypt,machine=False):
    if os.name!="nt": raise RuntimeError("Windows DPAPI required")
    crypt=ctypes.windll.crypt32; kernel=ctypes.windll.kernel32
    buf=(ctypes.c_ubyte*len(data)).from_buffer_copy(data)
    src=BLOB(len(data),ctypes.cast(buf,ctypes.POINTER(ctypes.c_ubyte))); dst=BLOB()
    fn=crypt.CryptProtectData if encrypt else crypt.CryptUnprotectData
    fn.argtypes=[ctypes.POINTER(BLOB),ctypes.c_void_p,ctypes.POINTER(BLOB),ctypes.c_void_p,ctypes.c_void_p,w.DWORD,ctypes.POINTER(BLOB)]
    fn.restype=w.BOOL
    kernel.LocalFree.argtypes=[ctypes.c_void_p]; kernel.LocalFree.restype=ctypes.c_void_p
    ok=fn(ctypes.byref(src),None,None,None,None,1 | (4 if encrypt and machine else 0),ctypes.byref(dst))
    if not ok: raise ctypes.WinError()
    try: return ctypes.string_at(dst.pbData,dst.cbData)
    finally:
        if dst.pbData:
            kernel.LocalFree(ctypes.cast(dst.pbData,ctypes.c_void_p))
def seal(text): return base64.b64encode(_dpapi(text.encode("utf-8"),True)).decode("ascii")
def seal_machine(text): return base64.b64encode(_dpapi(text.encode("utf-8"),True,machine=True)).decode("ascii")
def unseal(data): return _dpapi(base64.b64decode(data),False).decode("utf-8")
def run(args,**kw):
    return subprocess.run([str(x) for x in args],creationflags=NO_WINDOW,**kw)
def popen(args,**kw):
    return subprocess.Popen([str(x) for x in args],creationflags=NO_WINDOW,**kw)
def free_port(port):
    with socket.socket() as s:
        try:s.bind(("127.0.0.1",port)); return True
        except OSError:return False
def choose_port(start,end):
    for i in range(start,end+1):
        if free_port(i):return i
    raise RuntimeError("No free local web port was found.")
def get_url(url,timeout=3,headers=None):
    req=urllib.request.Request(url,headers=headers or {})
    # Local status checks must never traverse the system proxy.
    handler=urllib.request.ProxyHandler({}) if url.startswith("http://127.0.0.1:") else urllib.request.ProxyHandler()
    with urllib.request.build_opener(handler).open(req,timeout=timeout) as r:return r.read(100000)
def owner_healthy(port):
    try:return get_url(f"http://127.0.0.1:{port}/healthz",2)==b"SFF_OWNER_ONLINE_OK"
    except Exception:return False
def valid_public_url(value):
    return isinstance(value,str) and bool(re.fullmatch(r"https://[A-Za-z0-9.-]+",value))
def agent_url(api_port,web_port):
    try:
        d=json.loads(get_url(f"http://127.0.0.1:{api_port}/api/tunnels",2))
        for t in d.get("tunnels",[]):
            addr=str(t.get("config",{}).get("addr","")).rstrip("/")
            url=t.get("public_url")
            if valid_public_url(url) and addr in (f"http://127.0.0.1:{web_port}",f"127.0.0.1:{web_port}"):
                return url
    except Exception:pass
    return None
def existing_token():
    # The user's own existing ngrok configuration; never log the token.
    candidate=pathlib.Path(os.environ.get("LOCALAPPDATA",""))/"ngrok"/"ngrok.yml"
    try:
        text=candidate.read_text(encoding="utf-8-sig")
        m=re.search(r"(?m)^\s*authtoken\s*:\s*['\"]?([A-Za-z0-9_-]{20,})['\"]?\s*(?:#.*)?$",text)
        return m.group(1) if m else ""
    except OSError:return ""
def find_ngrok():
    p=shutil.which("ngrok") or shutil.which("ngrok.exe")
    if p:return p
    alias=pathlib.Path(os.environ.get("LOCALAPPDATA",""))/"Microsoft"/"WindowsApps"/"ngrok.exe"
    return str(alias) if alias.exists() else None
def pythonw(exe):
    p=pathlib.Path(exe).with_name("pythonw.exe")
    return str(p if p.exists() else exe)
def configure_shortcuts(python):
    for kind,script in [("Desktop","dashboard.py")]:
        # Environment values avoid concatenating user paths into PowerShell source.
        ps="$s=New-Object -ComObject WScript.Shell; $d=[Environment]::GetFolderPath($env:SFF_SHORTCUT_KIND); if (!$d) {throw 'Folder unavailable'}; $l=$s.CreateShortcut((Join-Path $d 'SFF Owner Online.lnk')); $l.TargetPath=$env:SFF_PYTHONW; $l.Arguments='\"'+$env:SFF_SCRIPT+'\"'; $l.WorkingDirectory=$env:SFF_ROOT; $l.Description='SFF Owner Online'; $l.Save()"
        env=dict(os.environ,SFF_SHORTCUT_KIND=kind,SFF_PYTHONW=pythonw(python),SFF_SCRIPT=str(ROOT/script),SFF_ROOT=str(ROOT))
        run(["powershell.exe","-NoProfile","-NonInteractive","-Command",ps],env=env,check=True,capture_output=True)
def start_runner():
    if (ROOT/"service-installed.json").exists():
        # SCM owns the processes; non-admin dashboard never spawns a duplicate.
        try:
            from windows_service import exists,state,start
            if exists() and state()!=4:start()
        except Exception:pass
        return
    cfg=read_json(SETTINGS,{})
    if cfg.get("python"):
        popen([pythonw(cfg["python"]),ROOT/"runner.py"],cwd=ROOT,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
