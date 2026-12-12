#!/usr/bin/env python3
"""Builds data/processed/benchmarks.csv from the pqm4 benchmark tables (data/raw/pqm4/benchmarks.md).
Only values present in that file are used; nothing is estimated.
 - cycles are AVERAGE cycle counts measured at 24 MHz (pqm4 README) -> time_ms = cycles / 24,000 (DERIVED)
 - ram_used_kb = stack bytes / 1024 (pqm4 'Memory Evaluation' tables)
 - implementation = 'clean' (portable C reference from PQClean), chosen consistently for all rows
 - SLH-DSA rows use pqm4's SPHINCS+ 'simple' results (predecessor of SLH-DSA; not byte-identical to FIPS 205) -> proxy
 - cpu_class = cortex-m4 (pqm4 targets Cortex-M4 boards). NOT measured on ESP32-S3 / Cortex-A."""
import csv, re, pathlib
ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = "https://github.com/mupq/pqm4/blob/master/benchmarks.md"
MAP = {"ml-kem-512":"algo_mlkem512","ml-kem-768":"algo_mlkem768","ml-kem-1024":"algo_mlkem1024",
       "ml-dsa-44":"algo_mldsa44","ml-dsa-65":"algo_mldsa65","ml-dsa-87":"algo_mldsa87",
       "sphincs-sha2-128s-simple":"algo_slhdsa_128s","sphincs-sha2-128f-simple":"algo_slhdsa_128f"}
OPS_KEM, OPS_SIG = ("keygen","encaps","decaps"), ("keygen","sign","verify")
text = (ROOT/"data/raw/pqm4/benchmarks.md").read_text(encoding="utf-8")
speed_part, mem_part = text.split("# Memory Evaluation")[0], text.split("# Memory Evaluation")[1].split("# Hashing Evaluation")[0]
num = lambda s: int(s.replace(",", ""))
speed, mem = {}, {}
for line in speed_part.splitlines():
    c = [x.strip() for x in line.strip("|").split("|")]
    if len(c) >= 5 and c[1] == "clean":
        name = re.sub(r"\s*\(.*\)", "", c[0])
        if name in MAP: speed[name] = [num(re.search(r"AVG: ([\d,]+)", x).group(1)) for x in c[2:5]]
for line in mem_part.splitlines():
    c = [x.strip() for x in line.strip("|").split("|")]
    if len(c) >= 5 and c[1] == "clean" and c[0] in MAP and re.fullmatch(r"[\d,]+", c[2]):
        mem[c[0]] = [num(x) for x in c[2:5]]
rows = []
for name, algo in MAP.items():
    ops = OPS_KEM if "kem" in name else OPS_SIG
    for i, op in enumerate(ops):
        rows.append([algo, "cortex-m4", op, round(mem[name][i]/1024, 2), round(speed[name][i]/24000, 3), SRC, "clean", speed[name][i], 24])
out = ROOT/"data/processed/benchmarks.csv"
with open(out, "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["algo_id","cpu_class","operation","ram_used_kb","time_ms","source"])
    w.writerows([[row[0], row[1], row[2], row[3], row[4], row[5]] for row in rows])
print(len(rows), "rows ->", out)
