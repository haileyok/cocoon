#!/usr/bin/env python3
"""lines.py DIR [REFERENCE]: a table of what lines.sh measured, each build beside the reference (label ref)."""
import collections, glob, json, os, statistics, sys

d, ref = sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "ref"
runs, order = collections.defaultdict(list), []
for f in sorted(glob.glob(d + "/*.json"), key=os.path.getmtime):
    label, name, clients, _ = os.path.basename(f)[:-5].split(",")
    runs[name, int(clients), label].append(json.load(open(f)))
    if (name, int(clients)) not in order:
        order.append((name, int(clients)))
labels = sorted({k[2] for k in runs}, key=lambda l: (l != ref, l))


def figures(js):
    med = lambda f: statistics.median([f(j) for j in js])
    out = dict(
        rate=med(lambda j: j["okPerSec"]),
        p50=med(lambda j: j["all"]["p50ms"]),
        p99=med(lambda j: j["all"]["p99ms"]),
        max=med(lambda j: j["all"]["maxMs"]),
        cpu=med(lambda j: j["server"]["cpuMsPerOp"]),
        cores=med(lambda j: j["server"]["cpuCores"]),
        kb=med(lambda j: j["all"]["mbPerSec"] * 1000 / max(j["okPerSec"], 1e-9)),
        gc=med(lambda j: j["server"].get("gcCPUShare", 0)) * 100,
        rss=max(j["server"]["peakRSSMB"] for j in js),
        errors=sum(j["totalErrors"] for j in js),
        n=len(js),
    )
    rates = [j["okPerSec"] for j in js]
    out["spread"] = (max(rates) - min(rates)) / max(out["rate"], 1e-9) * 100
    return out


num = lambda x: f"{x:,.0f}" if x >= 100 else f"{x:.1f}" if x >= 10 else f"{x:.2f}" if x >= 0.1 else f"{x:.3f}"
print("| request | clients | build | per s | times ref | CPU ms | CPU ratio | p50 ms | p99 ms | max ms | core busy | KB an answer | GC % | spread % | runs |")
print("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
errors = []
for name, clients in order:
    base = runs.get((name, clients, ref))
    base = base and figures(base)
    for l in labels:
        js = runs.get((name, clients, l))
        if not js:
            continue
        try:
            f = figures(js)
        except (ValueError, ZeroDivisionError, KeyError) as e:
            print(f"| {name} | {clients} | {l} | nothing ({e!r}) |" + " |" * 11)
            continue
        ratio = lambda a, b: f"**{a / b:.1f}**" if base and l != ref and a and b else ""
        print(f"| {name} | {clients} | {l} | {num(f['rate'])} | {ratio(f['rate'], base and base['rate'])} | {num(f['cpu'])} | {ratio(base['cpu'], f['cpu']) if base else ''} "
              f"| {num(f['p50'])} | {num(f['p99'])} | {num(f['max'])} | {f['cores']:.2f} | {num(f['kb'])} | {f['gc']:.1f} | {f['spread']:.0f} | {f['n']} |")
        if f["errors"]:
            errors.append(f"{name} {clients} {l}: {f['errors']} errors, " + str([m for j in js for o in j["ops"] for m in (o.get("errorMsgs") or {}).items()][:2]))
print()
print("\n".join(errors) or "0 errors")
