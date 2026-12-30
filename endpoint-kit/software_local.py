"""Local allowlist-only software observations. Never install, update or query network."""
import os,platform,plistlib,re,subprocess
from software_contract import observation,text
LINUX_NAME=re.compile(r"[a-z0-9][a-z0-9+.-]{0,99}(?::[a-z0-9][a-z0-9-]{0,29})?")
MAC_NAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,159}")
def allowlist(selected):
    if not isinstance(selected,list) or not 1<=len(selected)<=50 or any(not text(x,160) for x in selected) or len(set(selected))!=len(selected):
        raise ValueError("Explicit unique allowlist of 1–50 products required")
    return set(selected)
def linux_rows(selected,system):
    if any(not LINUX_NAME.fullmatch(x) for x in selected):raise ValueError("Invalid Debian/Ubuntu package name")
    env=dict(os.environ,LC_ALL="C")
    # Read installed binary versions; no apt update, and no shell.
    proc=subprocess.run(["/usr/bin/dpkg-query","-W","-f=${db:Status-Abbrev}\t${binary:Package}\t${Version}\n",*sorted(selected)],capture_output=True,text=True,timeout=12,env=env)
    if proc.returncode not in (0,1) or len(proc.stdout)>500_000:raise ValueError("Package query failed")
    out=[]
    for line in proc.stdout.splitlines():
        bits=line.split("\t")
        if len(bits)!=3:continue
        status,name,ver=bits
        # An explicitly requested unqualified binary name may be architecture-qualified in dpkg.
        if not LINUX_NAME.fullmatch(name) or not status.startswith("ii") or (name not in selected and name.split(":")[0] not in selected):continue
        candidate=None
        try:
            p=subprocess.run(["/usr/bin/apt-cache","policy",name],capture_output=True,text=True,timeout=3,env=env)
            m=re.search(r"^\s*Candidate:\s*(\S+)\s*$",p.stdout,re.M)
            if p.returncode==0 and m and m[1]!="(none)" and text(m[1],128) and subprocess.run(["/usr/bin/dpkg","--compare-versions",ver,"lt",m[1]],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=2).returncode==0:
                candidate=m[1]
        except (OSError,subprocess.SubprocessError):pass
        out.append(observation({"platform":system,"product":name,"version":ver,"available":candidate}))
    return out
def windows_rows(selected):
    import winreg
    out=[]
    # Only machine-level uninstall display name and version; never execute uninstall strings or WMI MSI repair.
    for view in (winreg.KEY_WOW64_32KEY,winreg.KEY_WOW64_64KEY):
        try:root=winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",0,winreg.KEY_READ|view)
        except OSError:continue
        with root:
            count=winreg.QueryInfoKey(root)[0]
            if count>10000:raise ValueError("Registry entry limit")
            for i in range(count):
                try:
                    with winreg.OpenKey(root,winreg.EnumKey(root,i)) as sub:
                        name,_=winreg.QueryValueEx(sub,"DisplayName")
                        if not isinstance(name,str) or name not in selected:continue
                        ver,_=winreg.QueryValueEx(sub,"DisplayVersion")
                        if not text(ver,128):continue
                        out.append(observation({"platform":"Windows","product":name,"version":ver,"available":None}))
                except OSError:continue
    return out
def mac_rows(selected):
    if any(not MAC_NAME.fullmatch(x) for x in selected):raise ValueError("Exact package receipt identifiers required")
    out=[]
    for pkg in sorted(selected):
        p=subprocess.run(["/usr/sbin/pkgutil","--pkg-info-plist",pkg],capture_output=True,timeout=3)
        if p.returncode!=0:continue
        if len(p.stdout)>100000:raise ValueError("Receipt limit")
        data=plistlib.loads(p.stdout);version=data.get("pkg-version")
        if data.get("pkgid")==pkg and text(version,128):out.append(observation({"platform":"macOS","product":pkg,"version":version,"available":None}))
    return out
def collect(selected):
    selected=allowlist(selected)
    osname=platform.system()
    if osname=="Linux":
        distro=platform.freedesktop_os_release().get("ID")
        if distro not in ("debian","ubuntu"):raise ValueError("Debian or Ubuntu required")
        records=linux_rows(selected,"Ubuntu" if distro=="ubuntu" else "Debian")
    elif osname=="Windows":records=windows_rows(selected)
    elif osname=="Darwin":records=mac_rows(selected)
    else:raise ValueError("Unsupported software inventory platform")
    # Remove identical registry observations. Preserve multiple distinct versions.
    unique={(r["platform"],r["product"],r["version"],r["available"]):r for r in records}
    if len(unique)>200:raise ValueError("Too many versions; shorten allowlist")
    return list(unique.values())
