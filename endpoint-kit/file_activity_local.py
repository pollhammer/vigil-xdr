#!/usr/bin/env python3
"""Opt-in bounded directory metadata sampler; no file content or names leave the tool."""
import argparse
import datetime
import json
import os
import pathlib
import stat
import time

MAX_ENTRIES=4096
MAX_INTERVAL=60

def snapshot(directory):
    p=pathlib.Path(directory)
    if p.is_symlink() or not p.is_dir():raise ValueError("Explicit non-symlink directory required")
    result={}
    with os.scandir(p) as entries:
        for index,e in enumerate(entries):
            if index>=MAX_ENTRIES:raise ValueError("Directory exceeds sampler entry limit")
            try:st=e.stat(follow_symlinks=False)
            except FileNotFoundError:continue
            if not stat.S_ISREG(st.st_mode) or not st.st_ino or st.st_nlink!=1:continue
            # A local inode identifies a rename without opening any file.
            result[(st.st_dev,st.st_ino)]=(e.name,pathlib.Path(e.name).suffix.casefold())
    return result

def compare(before,after):
    known={ext for _,ext in before.values()}
    changes=[(before[k],after[k]) for k in before.keys()&after.keys() if before[k][0]!=after[k][0]]
    unusual=sum(old[1]!=new[1] and bool(new[1]) and new[1] not in known for old,new in changes)
    if unusual<40:return None
    return {"timestamp":datetime.datetime.now(datetime.timezone.utc).isoformat(),"source":"endpoint","asset":"local","actor":"file_activity_sampler","action":"file_change_burst","count":unusual,"bytes":0,"message":"Unusual rename batch reported; review required","indicators":["mass_rename","unusual_extension"]}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory")
    parser.add_argument("--seconds",type=int,default=10)
    a=parser.parse_args()
    if not 1<=a.seconds<=MAX_INTERVAL:parser.error("Interval must be 1–60 seconds")
    try:
        p=pathlib.Path(a.directory).absolute()
        start=p.stat();before=snapshot(p);time.sleep(a.seconds)
        end=p.stat()
        if (start.st_dev,start.st_ino)!=(end.st_dev,end.st_ino):raise ValueError("Directory changed")
        event=compare(before,snapshot(p))
        if event:print(json.dumps(event,ensure_ascii=True))
    except (ValueError,OSError) as e:
        parser.exit(2,"File activity sample failed: "+type(e).__name__+"\n")

if __name__=="__main__":main()
