"""Standard Windows SCM service; accepts normal Administrator stop and removal."""
import ctypes,ctypes.wintypes as W,json,os,pathlib,sys,threading,traceback
NAME="ManPollXDR"
CONFIG=pathlib.Path(sys.argv[1]).resolve() if len(sys.argv)>1 else pathlib.Path(os.environ["ProgramData"])/"ManPollXDR"/"agent.json"
cfg=json.loads(CONFIG.read_text(encoding="utf-8"))
if cfg.get("pq_required") is True:
    os.environ["OPENSSL_CONF"]=str(pathlib.Path(__file__).resolve().with_name("pq-openssl.cnf"))
from agent import Agent,bootstrap
api=ctypes.WinDLL("Advapi32.dll",use_last_error=True)
SERVICE_WIN32_OWN_PROCESS=0x10
START_PENDING,STOP_PENDING,RUNNING,STOPPED=2,3,4,1
class STATUS(ctypes.Structure):
    _fields_=[("dwServiceType",W.DWORD),("dwCurrentState",W.DWORD),("dwControlsAccepted",W.DWORD),("dwWin32ExitCode",W.DWORD),("dwServiceSpecificExitCode",W.DWORD),("dwCheckPoint",W.DWORD),("dwWaitHint",W.DWORD)]
HANDLER=ctypes.WINFUNCTYPE(W.DWORD,W.DWORD,W.DWORD,W.LPVOID,W.LPVOID)
MAIN=ctypes.WINFUNCTYPE(None,W.DWORD,ctypes.POINTER(W.LPWSTR))
class ENTRY(ctypes.Structure):
    _fields_=[("name",W.LPWSTR),("main",MAIN)]
api.RegisterServiceCtrlHandlerExW.argtypes=[W.LPCWSTR,HANDLER,W.LPVOID];api.RegisterServiceCtrlHandlerExW.restype=W.HANDLE
api.SetServiceStatus.argtypes=[W.HANDLE,ctypes.POINTER(STATUS)];api.SetServiceStatus.restype=W.BOOL
api.StartServiceCtrlDispatcherW.argtypes=[ctypes.POINTER(ENTRY)];api.StartServiceCtrlDispatcherW.restype=W.BOOL
handle=None;running_agent=None;stop=threading.Event()
def report(state,code=0):
    accepted=5 if state==RUNNING else 0
    status=STATUS(SERVICE_WIN32_OWN_PROCESS,state,accepted,code,0,1 if state in (START_PENDING,STOP_PENDING) else 0,20000 if state in (START_PENDING,STOP_PENDING) else 0)
    if handle:api.SetServiceStatus(handle,ctypes.byref(status))
@HANDLER
def control(code,_,__,___):
    if code in (1,5):
        stop.set()
        if running_agent:running_agent.running=False
        report(STOP_PENDING)
    return 0
@MAIN
def service_main(_,__):
    global handle,running_agent
    handle=api.RegisterServiceCtrlHandlerExW(NAME,control,None)
    if not handle:return
    report(START_PENDING);exitcode=0
    try:
        # Keep a bounded, restricted service log; never log tokens.
        log=CONFIG.parent/"service.log"
        if log.exists() and log.stat().st_size>2_000_000:log.replace(CONFIG.parent/"service.old.log")
        with log.open("a",encoding="utf-8",buffering=1) as stream:
            sys.stdout=sys.stderr=stream
            running_agent=Agent(bootstrap(cfg,CONFIG),CONFIG)
            if stop.is_set():running_agent.running=False
            report(RUNNING);running_agent.loop(False)
    except Exception:
        exitcode=1
        try:traceback.print_exc()
        except Exception:pass
    finally:
        if running_agent:running_agent.stop_background()
        if running_agent and running_agent.state.get("isolation")!="normal":
            try:running_agent.local_release()
            except Exception:exitcode=1
        report(STOPPED,exitcode)
entries=(ENTRY*2)(ENTRY(NAME,service_main),ENTRY(None,MAIN()))
if not api.StartServiceCtrlDispatcherW(entries):raise ctypes.WinError(ctypes.get_last_error())
