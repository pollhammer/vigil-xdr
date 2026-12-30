#!/usr/bin/env python3
"""Deterministic synthetic holdout benchmark; NOT real-world detection efficacy."""
import json,pathlib,random,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"endpoint-kit"))
from behavior import fit,score,FINDING_THRESHOLD
def normal(rng,source):
    if source=="endpoint":
        return {"cpu_pct":min(100,max(0,rng.gauss(20,5))),"memory_pct":max(0,rng.gauss(45,2)),"disk_pct":max(0,rng.gauss(40,1)),"process_count":max(1,rng.gauss(100,5))}
    return {"events":rng.randint(2,7),"operations":rng.randint(10,25),"bytes":rng.randint(10000,50000)}
def abnormal(rng,source,i):
    v=normal(rng,source)
    if source=="endpoint":
        key=["cpu_pct","memory_pct","disk_pct","process_count"][i%4]
        v[key]={"cpu_pct":rng.uniform(82,98),"memory_pct":rng.uniform(78,98),"disk_pct":rng.uniform(75,95),"process_count":rng.uniform(170,250)}[key]
    else:
        key=["events","operations","bytes"][i%3]
        v[key]={"events":rng.randint(75,350),"operations":rng.randint(500,5000),"bytes":rng.randint(5_000_000,20_000_000)}[key]
    # Half of the deviations are deliberately subtle/overlapping.
    if i%2==1:
        base=normal(rng,source)
        v[key]=base[key]+(v[key]-base[key])*(0.35 if source=="endpoint" else 0.02)
    return v
def main():
    report={"scope":"Synthetic held-out numeric deviations, not attacks; no real-world efficacy claims","seed":1400,"domains":{}}
    for idx,source in enumerate(("endpoint","ai")):
        rng=random.Random(1400+idx)
        m=fit(source,[normal(rng,source) for _ in range(60)])
        negatives=[normal(rng,source) for _ in range(120)]
        # Legitimate high-workload minutes are not threats, but can cause warnings.
        for j in (20,60,100):
            if source=="endpoint":negatives[j]["cpu_pct"]=85
            else:negatives[j]["bytes"]=6_000_000
        positives=[abnormal(rng,source,i) for i in range(40)]
        fp=sum(score(source,v,m)[0]>=FINDING_THRESHOLD for v in negatives)
        tp=sum(score(source,v,m)[0]>=FINDING_THRESHOLD for v in positives)
        report["domains"][source]={"training":60,"normal_holdout":120,"synthetic_outliers":40,"true_positive":tp,"false_positive":fp,"true_negative":120-fp,"false_negative":40-tp,"recall":tp/40,"false_positive_rate":fp/120}
    print(json.dumps(report,indent=2))
if __name__=="__main__":main()
