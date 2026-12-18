#!/usr/bin/env python3
"""lines.py DIR [REFERENCE]: a table of what lines.sh measured, each build beside the reference (label ref).

If a build ran twice, the second time as same or LABELagain, the table has only the rounds in
which the two agree: over all lines their rates differ by at most 5%, and by at most 10% in
the line in the middle. If they never do, it has every round and says so.

A line with a fixed number of requests that has to read from the disk counts only in rounds in
which every build read what it does in its other rounds, within 5%. Otherwise the kernel took
pages back in between, and the runs didn't do the same work.

A run counts only if the sibling threads of the server's cores were at most 10% busy. CPU time
per request, and what is made of it, comes from all such runs, also in rounds whose rates don't
count: others on the machine change it far less than the rate.

A ratio is taken within each round, and the one in the middle is shown. If there is no round in
which both runs count, it comes from all rounds and is marked with +."""
import collections, glob, json, math, os, statistics, sys

d, ref = sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "ref"
runs, order, rounds, builds = collections.defaultdict(list), [], collections.defaultdict(dict), []
allRuns, beside = collections.defaultdict(list), {}
machine = collections.defaultdict(list)
if os.path.exists(d + "/machine.tsv"):
    for line in open(d + "/machine.tsv"):
        what, *rest = line.rstrip("\n").split("\t")
        label, name, clients, rep = what.split(",")
        rest = [float(x or 0) for x in rest]
        machine[int(rep)].append(rest)
        if len(rest) > 8:
            beside[label, name, int(clients), int(rep)] = rest[8]
busy = lambda k, rep: beside.get((k[2], k[0], k[1], rep), 0) > 10
for f in sorted(glob.glob(d + "/*.json"), key=os.path.getmtime):
    label, name, clients, rep = os.path.basename(f)[:-5].split(",")
    rounds[int(rep)][name, int(clients), label] = json.load(open(f))
    if label not in builds:
        builds.append(label)
    if (name, int(clients)) not in order:
        order.append((name, int(clients)))
labels = sorted(builds, key=lambda l: (l != ref, l))

# Which rounds were steady?
first = next((l for l in builds if l not in (ref, "refgc", "same") and not l.endswith("again")), None)
pairs = [(first if l == "same" else l[:-5], l) for l in builds if l == "same" or l.endswith("again")]
rate = lambda j: (j.get("extra") or {}).get("fanout.deliveriesPerSec") or j["okPerSec"]
steady, about = [], []
for rep, all_ in sorted(rounds.items()):
    js = {k: j for k, j in all_.items() if not busy(k, rep)}
    off = [math.log(rate(js[n, c, b]) / rate(js[n, c, a])) for a, b in pairs for n, c in order if rate(js.get((n, c, a)) or {"okPerSec": 0}) and rate(js.get((n, c, b)) or {"okPerSec": 0})]
    mean, middle = (statistics.mean(off), statistics.median(map(abs, off))) if off else (0, 0)
    good = bool(off) and abs(mean) <= math.log(1.05) and middle <= math.log(1.1)
    if good:
        steady.append(rep)
    of = lambda i: [m[i] for m in machine.get(rep, []) if i < len(m)]
    shown = [f"{statistics.median(of(i)):.{n}f} ({max(of(i)):.{n}f})" if of(i) else "" for i, n in ((1, 0), (3, 0), (5, 2), (6, 0), (8, 0))]
    cpu = [math.log(js[n, c, b]["server"]["cpuMsPerOp"] / js[n, c, a]["server"]["cpuMsPerOp"]) for a, b in pairs for n, c in order if (n, c, a) in js and (n, c, b) in js]
    clock = f"{statistics.median(of(2)):.0f} ({min(of(2)):.0f})" if of(2) else ""
    about.append(f"| {rep} | {shown[0]} | {clock} | {shown[1]} | {shown[2]} | {shown[3]} | {shown[4]} | {sum(busy(k, rep) for k in all_)} of {len(all_)} | {f'{math.exp(statistics.mean(cpu)):.2f}' if cpu else ''} | " + (f"{math.exp(mean):.2f} | {math.expm1(middle) * 100:.0f} | {'yes' if good else 'no'} |" if off else "| | |"))
counted = steady or sorted(rounds)
uneven = {}
for name, clients, label in {k for js in rounds.values() for k in js}:
    js = {rep: rounds[rep][name, clients, label] for rep in rounds if (name, clients, label) in rounds[rep]}
    if len({j["totalOk"] for j in js.values()}) > 1:
        continue
    usual = statistics.median(j["server"].get("diskReadMB", 0) for j in js.values())
    for rep, j in js.items():
        if usual > 20 and abs(j["server"]["diskReadMB"] / usual - 1) > 0.05:
            uneven.setdefault((rep, name, clients), []).append(f"{label} read {j['server']['diskReadMB']:.0f} MB, usually {usual:.0f}")
for rep in sorted(rounds):
    for k, j in rounds[rep].items():
        if (rep, *k[:2]) not in uneven and not busy(k, rep):
            j["round"] = rep
            allRuns[k].append(j)
            if rep in counted:
                runs[k].append(j)
counts = {id(runs): {k: {j["round"] for j in js} for k, js in runs.items()}, id(allRuns): {k: {j["round"] for j in js} for k, js in allRuns.items()}}
weak = set()  # what has no run that counts, and is shown with those that don't
for k in {k for js in rounds.values() for k in js}:
    if not runs[k]:
        weak.add(k)
        runs[k] = list(allRuns[k]) or [rounds[rep][k] for rep in sorted(rounds) if k in rounds[rep]]
        allRuns[k] = allRuns[k] or runs[k]


def figures(js, allJs):
    med = lambda f, js=js: statistics.median([f(j) for j in js])
    out = dict(
        rate=med(lambda j: j["okPerSec"]),
        p50=med(lambda j: j["all"]["p50ms"]),
        p99=med(lambda j: j["all"]["p99ms"]),
        max=med(lambda j: j["all"]["maxMs"]),
        cpu=med(lambda j: j["server"]["cpuMsPerOp"], allJs),
        cores=med(lambda j: j["server"]["cpuCores"]),
        kb=med(lambda j: j["all"]["mbPerSec"] * 1000 / max(j["okPerSec"], 1e-9)),
        gc=med(lambda j: j["server"].get("gcCPUShare", 0)) * 100,
        rss=max(j["server"]["peakRSSMB"] for j in js),
        errors=sum(j["totalErrors"] for j in js),
        n=f"{len(js)} of {len(allJs)}",
    )
    rates = [j["okPerSec"] for j in js]
    out["spread"] = (max(rates) - min(rates)) / max(out["rate"], 1e-9) * 100
    return out


pooled = False


def beside_ref(k, which, value):
    """The ratio of value to the reference's, the middle one of the rounds in which both runs count."""
    global pooled
    a, b = (*k[:2], ref), k
    if k[2] == ref:
        return ""
    both = [rep for rep in counts[id(which)].get(a, set()) & counts[id(which)].get(b, set())]
    every = [rep for rep in rounds if a in rounds[rep] and b in rounds[rep]]
    of = [value(rounds[rep][b]) / value(rounds[rep][a]) for rep in both or every if value(rounds[rep][a]) and value(rounds[rep][b])]
    if not of:
        return ""
    pooled = pooled or not both
    return f"**{statistics.median(of):.1f}**{'' if both else '+'}"


num = lambda x: f"{x:,.0f}" if x >= 100 else f"{x:.1f}" if x >= 10 else f"{x:.2f}" if x >= 0.1 else f"{x:.3f}"
print("| request | clients | build | per s | times ref | CPU ms | CPU ratio | p50 ms | p99 ms | max ms | core busy | KB an answer | GC % | spread % | runs for the rate, for the CPU time |")
print("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
errors = []
fans = [k for k in order if any("fanout.deliveriesPerSec" in (j.get("extra") or {}) for l in labels for j in runs.get((*k, l), []))]
for name, clients in order:
    if (name, clients) in fans:
        continue
    for l in labels:
        js = runs.get((name, clients, l))
        if not js:
            continue
        try:
            f = figures(js, allRuns[name, clients, l])
        except (ValueError, ZeroDivisionError, KeyError) as e:
            print(f"| {name} | {clients} | {l} | nothing ({e!r}) |" + " |" * 11)
            continue
        k = name, clients, l
        print(f"| {name} | {clients} | {l}{'*' if (name, clients, l) in weak else ''} | {num(f['rate'])} | {beside_ref(k, runs, lambda j: j['okPerSec'])} | {num(f['cpu'])} | {beside_ref(k, allRuns, lambda j: 1 / max(j['server']['cpuMsPerOp'], 1e-9))} "
              f"| {num(f['p50'])} | {num(f['p99'])} | {num(f['max'])} | {f['cores']:.2f} | {num(f['kb'])} | {f['gc']:.1f} | {f['spread']:.0f} | {f['n']} |")
        if f["errors"]:
            errors.append(f"{name} {clients} {l}: {f['errors']} errors, " + str([m for j in js for o in j["ops"] for m in (o.get("errorMsgs") or {}).items()][:2]))
if fans:
    print("\n| consumers | build | writes per s | times ref | events per s | times ref | CPU us an event | CPU ratio | delay p50 ms | p99 ms | max ms | core busy | lost | runs |")
    print("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
for name, clients in fans:
    for l in labels:
        js = runs.get((name, clients, l))
        if not js:
            continue
        x = lambda k: statistics.median([j["extra"].get("fanout." + k, 0) for j in js])
        f = [statistics.median([j["okPerSec"] for j in js]), x("deliveriesPerSec"), x("cpuUsPerDelivery")]
        of = lambda n: lambda j: j["extra"].get("fanout." + n, 0)
        k = name, clients, l
        by = [beside_ref(k, runs, lambda j: j["okPerSec"]), beside_ref(k, runs, of("deliveriesPerSec")), beside_ref(k, allRuns, lambda j: 1 / max(of("cpuUsPerDelivery")(j), 1e-9))]
        print(f"| {name} | {l} | {num(f[0])} | {by[0]} | {num(f[1])} | {by[1]} | {num(f[2])} | {by[2]} | {num(x('lagMs.p50'))} | {num(x('lagMs.p99'))} | {num(x('lagMs.max'))} "
              f"| {statistics.median([j['server']['cpuCores'] for j in js]):.2f} | {sum(sum((j['extra'].get('fanout.lostConsumers') or {}).values()) for j in js)} | {len(js)} |")
        errors += [f"{name} {l}: {j['totalErrors']} errors" for j in js if j["totalErrors"]]
print()
print("\n".join(errors) or "0 errors")
if weak:
    print("\n* No run of these counts, or only for the CPU time. Shown is what there is.")
if pooled:
    print("\n+ There is no round in which both runs count. The ratio is the middle one of all rounds.")
print("\nThe machine in each round: the median of all lines, and the worst.\n")
print("| round | load | clock MHz | all disks write MB/s | ms a flush | MB read twice | siblings busy % | runs left out for that | same build, CPU time | same build, rate | differs by % in the line in the middle | counts |")
print("|---|---|---|---|---|---|---|---|---|---|---|---|")
print("\n".join(about))
for (rep, name, clients), what in sorted(uneven.items()):
    print(f"\nNot counted: {name} with {clients} clients in round {rep}, {'; '.join(what)}.")
if pairs and not steady:
    print("\nNO ROUND WAS STEADY. The rates are from all of them, and show only large differences.")
if not pairs:
    print("\nNo build ran twice, so nothing says which rounds to trust.")
