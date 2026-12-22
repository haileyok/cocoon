#!/usr/bin/env python3
"""answers.py ask LABEL | answers.py compare LABEL LABEL: do two servers with the same accounts answer alike?

"ask" is a HOOK of lines.sh. It sends the kinds of requests of onecore.sh and keeps the answers in
$RUN_DIR/answers/LABEL.json. OAuth with its proofs isn't in it (the conformance harness has it)."""
import hashlib, json, os, random, re, sys, urllib.error, urllib.parse, urllib.request

run, base = os.environ["RUN_DIR"], "http://127.0.0.1:" + os.environ.get("PORT", "2583")
out = run + "/answers"


def call(path, token=None, body=None, method=None, **params):
    url = base + path + ("?" + urllib.parse.urlencode(params, doseq=True) if params else "")
    h = {"X-Forwarded-For": f"203.0.113.{random.randrange(1, 250)}"}
    if token:
        h["Authorization"] = "Bearer " + token
    if isinstance(body, tuple):
        h["Content-Type"], body = body
    elif body is not None:
        h["Content-Type"], body = "application/json", json.dumps(body).encode()
    try:
        r = urllib.request.urlopen(urllib.request.Request(url, body, h, method=method), timeout=60)
    except urllib.error.HTTPError as e:
        r = e
    return r.status, r.headers.get("Content-Type"), r.read()


def varint(b, i):
    n = s = 0
    while True:
        n, s, i = n | (b[i] & 127) << s, s + 7, i + 1
        if b[i - 1] < 128:
            return n, i


def car(b):  # its header and its blocks in no order
    n, i = varint(b, 0)
    head, i, blocks = b[i : i + n].hex(), i + n, []
    while i < len(b):
        n, i = varint(b, i)
        blocks.append(hashlib.sha256(b[i : i + n]).hexdigest())
        i += n
    return [head, len(blocks), len(b), hashlib.sha256("".join(sorted(blocks)).encode()).hexdigest()]


def ask(label):
    seed = json.load(open(os.environ["PERF_DIR"] + "/state/seed.json"))
    rnd, got = random.Random(1), {}
    accounts = [a for a in seed["accounts"] if a["kind"] != "big"]
    some = rnd.sample(accounts, 150) + sorted(accounts, key=lambda a: -a["records"])[:20]

    def keep(name, key, r, turn=None):
        status, kind, b = r
        if turn and status == 200:
            b = turn(b)
        else:
            try:
                b = json.loads(b)
            except ValueError:
                b = [len(b), hashlib.sha256(b).hexdigest()]
        got[f"{name} {key}"] = [status, kind, b]

    for a in some:
        did, token = a["did"], a["accessJwt"]
        for c, k, _ in a.get("sample") or []:
            keep("getRecord", f"{did}/{c}/{k}", call("/xrpc/com.atproto.repo.getRecord", repo=did, collection=c, rkey=k))
        keep("listRecords", did, call("/xrpc/com.atproto.repo.listRecords", repo=did, collection="app.bsky.feed.post", limit=50))
        keep("getSession", did, call("/xrpc/com.atproto.server.getSession", token))
        keep("getUnreadCount", did, call("/xrpc/app.bsky.notification.getUnreadCount", token))
        for cid in (seed["blobs"].get(did) or [])[:3]:
            keep("getBlob", f"{did}/{cid}", call("/xrpc/com.atproto.sync.getBlob", did=did, cid=cid))
    for a in some[:30]:
        keep("getTimeline", a["did"], call("/xrpc/app.bsky.feed.getTimeline", a["accessJwt"], limit=50))
        keep("getRepo", a["did"], call("/xrpc/com.atproto.sync.getRepo", did=a["did"]), car)
    for i, a in enumerate(some[:30]):
        did, token = a["did"], a["accessJwt"]
        rec = {"$type": "app.bsky.feed.post", "text": f"answers {i}", "createdAt": "2026-12-18T00:00:00.000Z"}
        keep("createRecord", did, call("/xrpc/com.atproto.repo.createRecord", token, {"repo": did, "collection": "app.bsky.feed.post", "record": rec}))
        keep("refreshSession", did, call("/xrpc/com.atproto.server.refreshSession", a["refresh"], method="POST"))
        for n in (100_000, 500_000):
            body = b"\x89PNG\r\n\x1a\n" + random.Random(f"{i} {n}").randbytes(n - 8)
            keep("uploadBlob", f"{did} {n}", call("/xrpc/com.atproto.repo.uploadBlob", token, ("image/png", body)))
    os.makedirs(out, exist_ok=True)
    json.dump(got, open(f"{out}/{label}.json", "w"))


OWN = {"accessJwt", "refreshJwt", "rev", "cursor"}  # differ between two servers, or two calls to one
CREATED = {"uri", "cid"}  # of a record just made: the server chooses its key


def same(name, x):
    if isinstance(x, dict):
        own = OWN | (CREATED if name == "createRecord" and "validationStatus" in x else set())
        own |= {"cid"} if name == "createRecord" else set()
        return {k: "..." if k in own else same(name, v) for k, v in x.items()}
    if isinstance(x, list):
        return [same(name, v) for v in x]
    return x


def compare(a, b):
    a, b = (json.load(open(f"{out}/{l}.json")) for l in (a, b))
    assert a.keys() == b.keys()
    kinds = {}
    for k in a:
        name = k.split()[0]
        n = kinds.setdefault(name, [0, 0, 0, []])
        n[0] += 1
        n[2] += a[k][0] != 200
        if same(name, a[k]) != same(name, b[k]):
            n[1] += 1
            n[3].append(k)
    for name, (n, d, bad, which) in kinds.items():
        print(f"{name}: {n} answers, {d} differ, {bad} not 200")
        for k in which[:2]:
            print("  ", k, *("\n     " + json.dumps(same(name, x[k]))[:600] for x in (a, b)))


if __name__ == "__main__" and len(sys.argv) > 2:
    ask(sys.argv[2]) if sys.argv[1] == "ask" else compare(*sys.argv[2:4])
else:
    sys.exit(__doc__)
