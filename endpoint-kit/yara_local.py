#!/usr/bin/env python3
"""Explicit local single-file YARA preview. No service, remote invocation, or file modification."""
import argparse
import datetime
import json
import os
import pathlib
import shutil
import stat
import subprocess
import tempfile

RULES=pathlib.Path(__file__).resolve().with_name("vigilyn-preview.yar")
IDS=frozenset(("vigilyn_lab_canary","vigilyn_script_download_exec_indicators","vigilyn_process_injection_indicators"))
MAX_BYTES=16*1024*1024

def scan(path):
    exe=shutil.which("yara")
    if not exe:raise RuntimeError("YARA CLI is not installed")
    p=pathlib.Path(path).absolute()
    # Do not accept special files, symlinks, directories, or unbounded inputs.
    if p.is_symlink() or not p.is_file():raise ValueError("Regular non-symlink file required")
    fd=os.open(p,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0)|getattr(os,"O_BINARY",0))
    with os.fdopen(fd,"rb") as f:
        info=os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size>MAX_BYTES:raise ValueError("Regular file <= 16 MiB required")
        data=f.read(MAX_BYTES+1)
        if len(data)>MAX_BYTES:raise ValueError("File exceeds size limit")
    with tempfile.TemporaryDirectory(prefix="vigilyn-yara-") as tmp:
        target=pathlib.Path(tmp)/"sample"
        target.write_bytes(data)
        # Only bundled source rules, never remote or compiled rules.
        result=subprocess.run([exe,"-a","5",str(RULES),str(target)],capture_output=True,timeout=10,check=True)
    names=set()
    for line in result.stdout.decode("utf-8",errors="strict").splitlines():
        name=line.split(" ",1)[0]
        if name not in IDS:raise RuntimeError("Unexpected YARA result")
        names.add(name)
    stamp=datetime.datetime.now(datetime.timezone.utc).isoformat()
    return [{"timestamp":stamp,"source":"endpoint","asset":"local","actor":"local_yara","action":"yara_match","message":"Local YARA rule matched; review required","count":1,"bytes":0,"indicators":[name]} for name in sorted(names)]

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file",help="Explicit local regular file (max 16 MiB)")
    args=parser.parse_args()
    try:
        for event in scan(args.file):print(json.dumps(event,ensure_ascii=True))
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as e:
        parser.exit(2,"YARA scan unavailable or failed: "+type(e).__name__+"\n")

if __name__=="__main__":main()
