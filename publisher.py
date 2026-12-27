"""Developer-only signed release builder. Private key stays DPAPI-encrypted on publisher's Windows PC."""
import base64,io,json,os,pathlib,re,subprocess,zipfile
import tkinter as tk
from tkinter import filedialog,messagebox,simpledialog
from auto_update import FILES,PRODUCT,canonical,sha,validate_feed,fingerprint,verify_signature,LIMIT
HOME=pathlib.Path(os.environ.get("LOCALAPPDATA",str(pathlib.Path.home())))/"SFF Update Publisher"
KEY=HOME/"private-key.dpapi";PUB=HOME/"public-key.json";STATE=HOME/"publisher-state.json"
PS=r"""
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Security
$d=[Console]::In.ReadToEnd() | ConvertFrom-Json
$cp=[System.Security.Cryptography.CspParameters]::new(24)
$rsa=[System.Security.Cryptography.RSACryptoServiceProvider]::new(3072,$cp)
$rsa.PersistKeyInCsp=$false
if(Test-Path -LiteralPath $d.key){
  $sealed=[System.IO.File]::ReadAllBytes($d.key)
  $xml=[Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect($sealed,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser))
  $rsa.FromXmlString($xml)
}else{
  if($d.action -ne 'init'){throw 'Private signing key not initialized'}
  $xml=$rsa.ToXmlString($true)
  $sealed=[Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($xml),$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
  $file=[System.IO.File]::Open($d.key,[System.IO.FileMode]::CreateNew)
  try{$file.Write($sealed,0,$sealed.Length)}finally{$file.Dispose()}
}
$p=$rsa.ExportParameters($false)
$out=@{modulus=[Convert]::ToBase64String($p.Modulus); exponent=[Convert]::ToBase64String($p.Exponent)}
if($d.action -eq 'sign'){
  $bytes=[Convert]::FromBase64String($d.data)
  $out.signature=[Convert]::ToBase64String($rsa.SignData($bytes,[Security.Cryptography.CryptoConfig]::MapNameToOID('SHA256')))
}
$out | ConvertTo-Json -Compress
$rsa.Dispose()
"""
def key_action(action,data=b""):
    if os.name!="nt":raise RuntimeError("Publisher key generation must run on your own Windows PC.")
    HOME.mkdir(parents=True,exist_ok=True)
    result=subprocess.run(["powershell.exe","-NoProfile","-NonInteractive","-Command",PS],input=json.dumps({"key":str(KEY),"action":action,"data":base64.b64encode(data).decode()}),text=True,capture_output=True,timeout=60,creationflags=0x08000000)
    if result.returncode:raise RuntimeError("Publisher signing failed. Check the original Windows account and private-key file.")
    return json.loads(result.stdout)
def payload_from(src):
    with zipfile.ZipFile(src) as z:
        mapping={}
        for i in z.infolist():
            if not i.is_dir() and pathlib.PurePosixPath(i.filename).name in FILES:
                name=pathlib.PurePosixPath(i.filename).name
                if name in mapping:raise ValueError("Duplicate app file in source ZIP.")
                if i.file_size>LIMIT:raise ValueError("App file too large.")
                mapping[name]=z.read(i)
    if set(mapping)!=set(FILES):raise ValueError("Choose a complete SFF Owner ZIP containing the approved web files.")
    if sum(map(len,mapping.values()))>LIMIT:raise ValueError("App payload too large.")
    for name,data in mapping.items():
        if name.endswith(".py"):compile(data,name,"exec")
    return mapping
def create_release(src,build,version,out):
    payload=payload_from(src);stream=io.BytesIO()
    with zipfile.ZipFile(stream,"w",zipfile.ZIP_DEFLATED) as z:
        for n in FILES:z.writestr(n,payload[n])
    raw=stream.getvalue();artifact=f"sff-owner-build-{build}.zip"
    m={"schema":1,"product":PRODUCT,"build":build,"version":version,"artifact":artifact,"size":len(raw),"sha256":sha(raw),"files":{n:sha(payload[n]) for n in FILES}}
    signed=key_action("sign",canonical(m))
    public={k:signed[k] for k in ("modulus","exponent")}
    if not verify_signature(m,signed["signature"],public):raise RuntimeError("Signing self-check failed.")
    out.mkdir(parents=True,exist_ok=True)
    (out/artifact).write_bytes(raw)
    (out/"release.json").write_text(json.dumps({"manifest":m,"signature":signed["signature"]},indent=2),encoding="utf-8")
    return artifact
class Publisher(tk.Tk):
    def __init__(self):
        super().__init__();self.title("SFF Update Publisher");self.geometry("640x310");self.configure(bg="#0c1728")
        tk.Label(self,text="SFF Update Publisher",font=("Segoe UI",24,"bold"),fg="#e9f0f9",bg="#0c1728").pack(anchor="w",padx=24,pady=(24,8))
        tk.Label(self,text="Keep this tool and the private key on your own PC. Only upload the signed release files.",fg="#a9c4d8",bg="#0c1728",wraplength=580,justify="left").pack(anchor="w",padx=24,pady=8)
        for label,command in [("1. Create / export trusted channel",self.channel),("2. Sign new release ZIP",self.release)]:
            tk.Button(self,text=label,command=command,bg="#168fda",fg="white",font=("Segoe UI",12,"bold"),relief="flat",pady=10).pack(fill="x",padx=24,pady=7)
    def channel(self):
        feed=simpledialog.askstring("GitHub channel","Raw release.json URL:\nhttps://raw.githubusercontent.com/USER/REPO/main/updates/release.json",parent=self)
        if not feed:return
        try:
            feed=validate_feed(feed.strip());k=key_action("init")
            public={n:k[n] for n in ("modulus","exponent")}
            path=filedialog.asksaveasfilename(title="Save customer channel",initialfile="SFF_UPDATE_CHANNEL.json",defaultextension=".json",parent=self)
            if not path:return
            pathlib.Path(path).write_text(json.dumps({"feed":feed,"public_key":public},indent=2),encoding="utf-8")
            PUB.write_text(json.dumps(public),encoding="utf-8")
            messagebox.showinfo("SFF",f"Channel saved. Key fingerprint: {fingerprint(public)}\n\nKeep the private key on this Windows account. Import only the channel JSON on customer servers.",parent=self)
        except Exception as e:messagebox.showerror("SFF",str(e),parent=self)
    def release(self):
        if not KEY.exists():messagebox.showinfo("SFF","Create your publisher key/channel first.",parent=self);return
        src=filedialog.askopenfilename(title="Select new complete SFF Owner ZIP",filetypes=[("ZIP","*.zip")],parent=self)
        if not src:return
        prior=json.loads(STATE.read_text()).get("build",0) if STATE.exists() else 0
        build=simpledialog.askinteger("Release build","Enter a strictly increasing build number:",initialvalue=prior+1,minvalue=prior+1,maxvalue=999999999,parent=self)
        if build is None:return
        version=simpledialog.askstring("Release version","Version label, e.g. 2.5:",parent=self)
        if not version or not re.fullmatch(r"[A-Za-z0-9._-]{1,40}",version):messagebox.showerror("SFF","Invalid release version.",parent=self);return
        out=filedialog.askdirectory(title="Output folder for publication",parent=self)
        if not out:return
        try:
            artifact=create_release(src,build,version,pathlib.Path(out))
            STATE.write_text(json.dumps({"build":build}),encoding="utf-8")
            messagebox.showinfo("SFF",f"Signed release built. Upload {artifact} first, then release.json, to the GitHub updates folder. Do NOT upload the private key or customer configuration.",parent=self)
        except Exception as e:messagebox.showerror("SFF",str(e),parent=self)
if __name__=="__main__":Publisher().mainloop()
