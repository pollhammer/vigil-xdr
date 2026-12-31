"""Explicit Administrator install of Vigil's normal, removable Windows service."""
import ctypes,json,os,pathlib,subprocess,sys,zipfile,ssl
SERVICE="VigilXDR"
def run(*args,check=True):
    return subprocess.run(list(args),check=check,capture_output=True,text=True,timeout=35)
def main():
    if os.name!="nt":raise SystemExit("Dieses Paket ist für Windows.")
    if sys.version_info<(3,10):raise SystemExit("Python 3.10+ muss systemweit installiert sein.")
    if not ctypes.windll.shell32.IsUserAnAdmin():raise SystemExit("Bitte dieses Setup ausdrücklich als Administrator starten.")
    with zipfile.ZipFile(sys.argv[0]) as z:
        cfg=json.loads(z.read("bootstrap.json"))
        contents={n:z.read(n) for n in ("agent.py","monitor.py","pq_tls.py","agent_update.py","pq-openssl.cnf","windows_service.py","DISTLIB-LICENSE.txt","LICENSE","NOTICE")}
    if not cfg.get("enrollment_token"):raise SystemExit("Demo-Vorlage: Erstelle im eigenen Vigil-Server einen echten Installer.")
    if cfg.get("pq_required") and ssl.OPENSSL_VERSION_INFO[:2]<(3,5):raise SystemExit("Python mit OpenSSL 3.5+ erforderlich. Kein unverschlüsselter Rückfall.")
    py=pathlib.Path(sys.executable).resolve()
    if "appdata" in str(py).lower():raise SystemExit("Python muss für alle Benutzer in einem geschützten Systempfad installiert sein.")
    program=pathlib.Path(os.environ["ProgramFiles"])/"VigilXDR"
    data=pathlib.Path(os.environ["ProgramData"])/"VigilXDR"
    if run("sc.exe","query","ManPollXDR",check=False).returncode==0 or any((pathlib.Path(os.environ[key])/"ManPollXDR").exists() for key in ("ProgramFiles","ProgramData")):raise SystemExit("Vorhandener Alt-Agent; zuerst kontrolliert migrieren.")
    if program.exists() or data.exists() or run("sc.exe","query",SERVICE,check=False).returncode==0:raise SystemExit("Vigil ist bereits installiert. Bewusst deinstallieren oder Upgrade-Verfahren verwenden.")
    print("Vigil XDR – Systemdienst | Server:",cfg["controller"])
    print("Sichtbarer Systemdienst, nur Test-/Monitoringmodus. Administratoren können ihn jederzeit stoppen und entfernen.")
    if input("Installieren? [j/N] ").strip().lower() not in ("j","y","yes"):return
    program.mkdir();data.mkdir()
    # Protect before writing the registration code. Only Administrators/SYSTEM initially.
    run("icacls.exe",str(data),"/inheritance:r","/grant:r","*S-1-5-18:(OI)(CI)F","*S-1-5-32-544:(OI)(CI)F")
    run("icacls.exe",str(program),"/inheritance:r","/grant:r","*S-1-5-18:(OI)(CI)F","*S-1-5-32-544:(OI)(CI)F")
    for n,b in contents.items():(program/n).write_bytes(b)
    cfg["service_mode"]=True
    config=data/"agent.json";config.write_text(json.dumps(cfg,indent=2),encoding="utf-8")
    binpath=subprocess.list2cmdline([str(py),str(program/"windows_service.py"),str(config)])
    run("sc.exe","create",SERVICE,"binPath=",binpath,"start=","auto","obj=","NT SERVICE\\"+SERVICE,"DisplayName=","Vigil XDR Agent")
    account="NT SERVICE\\"+SERVICE
    run("icacls.exe",str(program),"/grant",account+":(OI)(CI)RX","/T")
    run("icacls.exe",str(data),"/grant",account+":(OI)(CI)M","/T")
    run("sc.exe","description",SERVICE,"Vigil XDR authorized endpoint monitoring service")
    run("sc.exe","failure",SERVICE,"reset=","86400","actions=","restart/60000/restart/60000/none/0")
    result=run("sc.exe","start",SERVICE,check=False)
    if result.returncode:print("Dienststart fehlgeschlagen. Prüfe Windows-Dienste und den geschützten Vigil-Dienstlog.")
    else:print("Systemdienst gestartet. Registrierung wird am Server bestätigt. Verwaltung: services.msc → Vigil XDR Agent")
    print("Administrator-Deinstallation: Dienst stoppen und löschen, eigene Vigil-Verzeichnisse kontrolliert entfernen.")
if __name__=="__main__":
    try:main()
    except Exception as exc:print("Installation fehlgeschlagen:",str(exc)[:300])
    finally:
        try:input("Enter zum Schließen …")
        except EOFError:pass
