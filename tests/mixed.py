"""Local only: each client uses its own 127.x address. Run from the project folder (Linux)."""
import collections, hashlib, itertools, re, http.client, os, subprocess, threading, time

def solve(token):
    for n in itertools.count():
        if hashlib.sha256(f"{token}:{n}".encode()).digest()[:2] == b"\0\0":
            return f"{token}:{n}"

def client(ip, rps, end, out, delay=0, keep=False):
    time.sleep(delay)
    jar = {}
    nxt = time.time()
    while time.time() < end:
        try:
            c = http.client.HTTPConnection("127.0.0.1", 8080, timeout=3, source_address=(ip, 0))
            c.request("GET", "/", headers=jar); r = c.getresponse(); body = r.read().decode()
            found = re.search(r'const t="([^"]+)"', body)
            if keep and found: jar = {"Cookie": "zeb=" + solve(found[1])}
            out[r.status] += 1; c.close()
        except Exception:
            out["error"] += 1
        nxt += 1 / rps
        time.sleep(max(0, nxt - time.time()))

def run(name, attackers, rate, smart=False):
    g = subprocess.Popen(["./target/release/zeb-ai"], env={**os.environ, "ENFORCE": "1"}, stdout=subprocess.DEVNULL)
    time.sleep(1)
    good, bad, new, end = collections.Counter(), collections.Counter(), collections.Counter(), time.time() + 45
    ts = [threading.Thread(target=client, args=(f"127.0.1.{i+1}", 1, end, good)) for i in range(20)]
    ts += [threading.Thread(target=client, args=(f"127.0.2.{i+1}", rate, end, bad, 15, smart)) for i in range(attackers)]
    ts += [threading.Thread(target=client, args=(f"127.0.3.{i+1}", 1, end, new, 25, True)) for i in range(5)]
    for t in ts: t.start()
    for t in ts: t.join()
    g.kill(); g.wait()
    pct = lambda c, k: 100 * c[k] / max(sum(c.values()), 1)
    print(f"{name}: normal success {pct(good,200):.1f}% of {sum(good.values())}; attack blocked {pct(bad,429):.1f}% of {sum(bad.values())}; newcomer success {pct(new,200):.1f}%")

procs = [subprocess.Popen(c, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for c in (
    ["python3", "ml/serve.py"],
    ["python3", "tests/backend.py"])]
time.sleep(2)
try:
    run("no attack", 0, 1)
    run("one heavy attacker", 1, 300)
    run("100 slow attackers", 100, 4)
    run("100 slow attackers solving the puzzle", 100, 4, True)
finally:
    for p in procs: p.kill()
