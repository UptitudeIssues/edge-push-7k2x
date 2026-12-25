#!/usr/bin/env python3
"""GHA harvester: poll requestrepo evlb90wt, save/parse r42_out_*, DELETE processed files, publish live status to repo."""
import json, base64, os, sys, time, re, threading, urllib.request, queue

RR_TOKEN = os.environ["RR_TOKEN"]
GH_TOKEN = os.environ["GITHUB_TOKEN"]
REPO = os.environ.get("GITHUB_REPOSITORY", "UptitudeIssues/edge-push-7k2x")
MINUTES = float(os.environ.get("MINUTES", "5"))
NEEDLE = "ec97c26b9ad4160c341193f2071392a92d0abc5e22d5ae4abe5182e9337c956f"
OS_DIR = "out"
os.makedirs(OS_DIR, exist_ok=True)
UA = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Chrome/139.0.0.0 Safari/537.36"}

def http(method, url, token, data=None, timeout=30, tries=3):
    for a in range(tries):
        try:
            req = urllib.request.Request(url, data=data, method=method, headers={**UA, "Authorization": "Bearer " + token, "Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            if e.code in (404, 409): return e.code, e.read()
            last = e.read()[:200]
            time.sleep(1 + a)
        except Exception as e:
            last = str(e)[:120]
            time.sleep(1 + a)
    return 0, str(last).encode()

def rr_list():
    for a in range(4):
        c, b = http("GET", "https://requestrepo.com/api/v2/files", RR_TOKEN, timeout=45, tries=1)
        if c == 200 and b[:1] == b"{":
            try: return json.loads(b)
            except Exception: pass
        time.sleep(1.5)
    return None

def gh_put(path, obj):
    body = base64.b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode()
    payload = {"message": f"live {path}", "content": body, "branch": "main"}
    c, b = http("GET", f"https://api.github.com/repos/{REPO}/contents/{path}?ref=main", GH_TOKEN, tries=1)
    if c == 200:
        try: payload["sha"] = json.loads(b)["sha"]
        except Exception: pass
    c, b = http("PUT", f"https://api.github.com/repos/{REPO}/contents/{path}", GH_TOKEN, data=json.dumps(payload).encode(), timeout=45, tries=3)
    return c

stats = {}; hits = []; seen = set(); processed = 0

def del_worker(q, sess_holder):
    import urllib.request as u
    while True:
        try: name = q.get_nowait()
        except queue.Empty: return
        http("DELETE", "https://requestrepo.com/api/v2/files/" + name, RR_TOKEN, timeout=15, tries=2)

def process(d):
    global processed
    new = [k for k in d if k.startswith("r42_out_") and k not in seen]
    todel = []
    for k in new:
        v = d[k]; seen.add(k)
        raw = v.get("raw") or ""
        try: body = base64.b64decode(raw)
        except Exception: continue
        open(f"{OS_DIR}/{k}", "wb").write(body); todel.append(k); processed += 1
        try: j = json.loads(body)
        except Exception: continue
        m = re.match(r'^r42_out_([a-z0-9]+)-(\d+)\.json$', k)
        tag = m.group(1) if m else "other"; idx = int(m.group(2)) if m else -1
        s = stats.setdefault(tag, {"n":0,"ips":0,"resp":0,"to":0,"err":0,"min_idx":10**9,"max_idx":-1,"last_ts":0})
        s["n"]+=1; s["ips"]+=int(j.get("n",0) or 0); s["resp"]+=int(j.get("responded",0) or 0)
        s["to"]+=int(j.get("to",0) or 0); s["err"]+=int(j.get("err",0) or 0)
        s["last_ts"]=max(s["last_ts"], j.get("ts",0) or 0)
        if idx>=0: s["min_idx"]=min(s["min_idx"],idx); s["max_idx"]=max(s["max_idx"],idx)
        for c in j.get("certList", []) or []:
            certs = c.get("certs") or []
            if any(x.get("bitfi") for x in certs) or c.get("alert"):
                rec = {"tag":tag,"id":j.get("id"),"ip":c.get("ip"),"ms":c.get("ms"),"alert":c.get("alert"),
                       "certs":[(x.get("fp"),x.get("bitfi"),x.get("amazon"),x.get("len")) for x in certs],
                       "needle": any(x.get("fp")==NEEDLE for x in certs)}
                hits.append(rec)
                if any(x.get("bitfi") for x in certs): print("!!! BITFI", json.dumps(rec), flush=True)
    # delete processed files in parallel
    q = queue.Queue()
    for k in todel: q.put(k)
    ths = [threading.Thread(target=del_worker, args=(q,None)) for _ in range(24)]
    for t in ths: t.start()
    for t in ths: t.join()
    return len(new)

def main():
    t0 = time.time(); loops = 0
    while time.time() - t0 < MINUTES * 60:
        loops += 1
        d = rr_list()
        n = 0
        if d is not None:
            n = process(d)
        uniq_fp = {}
        for h in hits:
            for fp, bitfi, amz, ln in h.get("certs", []):
                if bitfi: uniq_fp.setdefault(fp, {"n":0,"amz":amz,"len":ln,"ips":[]}); uniq_fp[fp]["n"] += 1
                if bitfi and len(uniq_fp[fp]["ips"]) < 5: uniq_fp[fp]["ips"].append(h["ip"])
        st = {"ts": int(time.time()), "loops": loops, "processed": processed, "list_files": (len(d) if d is not None else None),
              "new": n, "stats": stats, "bitfi_fps": uniq_fp, "hits_total": len(hits),
              "needle_hits": [h for h in hits if h.get("needle")]}
        c = gh_put("live_status.json", st)
        print(time.strftime('%H:%M:%S', time.gmtime()), "loop", loops, "new", n, "proc", processed, "files", (len(d) if d is not None else None), "status_put", c, "bitfi_fps", list(uniq_fp.keys()), flush=True)
        time.sleep(20)
    json.dump({"stats": stats, "hits": hits}, open("harvest_final.json", "w"))

if __name__ == "__main__":
    main()
