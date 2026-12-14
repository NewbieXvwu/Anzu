#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Report which AArch64 architecture extensions the native code under a root
file system uses, and which system registers it reads or writes.

    tools/isa-scan.py ROOT [--jobs N] [--json OUT] [--mnemonics OUT]

Every arm64 ELF file under ROOT (boot .oat files included) is disassembled
with llvm-objdump (LLVM 18 or later decodes every extension by default), and
each instruction is tagged with the extension it needs, if any. Function
names come from .symtab, .dynsym and the xz-compressed mini-debuginfo in
.gnu_debugdata, so a hit can be judged as gated (an ifunc or HWCAP-dispatched
variant) or not. Data placed in an executable section decodes as random
instructions, so an isolated hit is checked by hand before it counts.

Needs llvm-objdump, llvm-nm and llvm-objcopy on PATH (or LLVM_BIN).
"""
import argparse
import collections
import bisect
import json
import lzma
import multiprocessing
import os
import re
import subprocess
import sys
import tempfile

LLVM = os.environ.get("LLVM_BIN", "")
EM_AARCH64 = 183


def tool(name):
    return os.path.join(LLVM, name) if LLVM else name


# --- classification ---------------------------------------------------------

def mset(*names):
    return frozenset(names)


SIMPLE = {}
for feat, names in {
    "MTE": mset("irg", "gmi", "subp", "subps", "cmpp", "addg", "subg", "stg", "stzg",
                "st2g", "stz2g", "stgp", "ldg", "ldgm", "stgm", "stzgm"),
    "PAuth (hint space)": mset("paciasp", "pacibsp", "autiasp", "autibsp", "paciaz",
                               "pacibz", "autiaz", "autibz", "pacia1716", "pacib1716",
                               "autia1716", "autib1716", "xpaclri"),
    "PAuth (non-hint)": mset("pacia", "pacib", "pacda", "pacdb", "paciza", "pacizb",
                             "pacdza", "pacdzb", "autia", "autib", "autda", "autdb",
                             "autiza", "autizb", "autdza", "autdzb", "xpaci", "xpacd",
                             "pacga", "ldraa", "ldrab", "retaa", "retab", "braa", "brab",
                             "blraa", "blrab", "braaz", "brabz", "blraaz", "blrabz",
                             "eretaa", "eretab"),
    "PAuth_LR": mset("paciasppc", "pacibsppc", "autiasppc", "autibsppc", "retaasppc",
                     "retabsppc", "pacnbiasppc", "pacnbibsppc", "pacm"),
    "BTI": mset("bti"),
    "RDM": mset("sqrdmlah", "sqrdmlsh"),
    "DotProd": mset("sdot", "udot"),
    "I8MM": mset("smmla", "ummla", "usmmla", "usdot", "sudot"),
    "BF16": mset("bfdot", "bfmmla", "bfmlalb", "bfmlalt", "bfcvt", "bfcvtn", "bfcvtn2"),
    "FHM": mset("fmlal", "fmlal2", "fmlsl", "fmlsl2"),
    "LRCPC": mset("ldapr", "ldaprb", "ldaprh"),
    "LRCPC2": mset("ldapur", "ldapurb", "ldapurh", "ldapursb", "ldapursh", "ldapursw",
                   "stlur", "stlurb", "stlurh"),
    "LRCPC3": mset("ldiapp", "stilp", "ldap1", "stl1"),
    "FlagM": mset("cfinv", "rmif", "setf8", "setf16"),
    "FlagM2": mset("axflag", "xaflag"),
    "FRINTTS": mset("frint32x", "frint32z", "frint64x", "frint64z"),
    "JSCVT": mset("fjcvtzs"),
    "FCMA": mset("fcmla", "fcadd"),
    "AES": mset("aese", "aesd", "aesmc", "aesimc"),
    "SHA1": mset("sha1c", "sha1h", "sha1m", "sha1p", "sha1su0", "sha1su1"),
    "SHA256": mset("sha256h", "sha256h2", "sha256su0", "sha256su1"),
    "SHA512": mset("sha512h", "sha512h2", "sha512su0", "sha512su1"),
    "SHA3": mset("eor3", "bcax", "rax1", "xar"),
    "SM3": mset("sm3ss1", "sm3tt1a", "sm3tt1b", "sm3tt2a", "sm3tt2b", "sm3partw1",
                "sm3partw2"),
    "SM4": mset("sm4e", "sm4ekey"),
    "CRC32": mset("crc32b", "crc32h", "crc32w", "crc32x", "crc32cb", "crc32ch",
                  "crc32cw", "crc32cx"),
    "WFxT": mset("wfet", "wfit"),
    "SB": mset("sb"),
    "LS64": mset("ld64b", "st64b", "st64bv", "st64bv0"),
    "CLRBHB": mset("clrbhb"),
    "CHK": mset("chkfeat"),
    "CPA": mset("addpt", "subpt", "maddpt", "msubpt"),
    "RPRFM": mset("rprfm"),
    "FAMINMAX": mset("famax", "famin"),
    "LUT": mset("luti2", "luti4"),
    "SME": mset("smstart", "smstop"),
}.items():
    for n in names:
        SIMPLE[n] = feat

LSE = re.compile(r"^(?:(?:ld|st)(?:add|clr|eor|set|smax|smin|umax|umin)|swp|casp?)"
                 r"(?:a|al|l)?[bh]?$")
LSE128 = re.compile(r"^(?:ldclrp|ldsetp|swpp)(?:a|al|l)?$")
MOPS = re.compile(r"^(?:cpyf?|setg?)[pme]")
D128 = re.compile(r"^(?:rcw|sysp$|mrrs$|msrr$)")
ZREG = re.compile(r"\bz\d+\b|\bpn?\d+(?:/[zm]|\.[bhsdq])?\b|\bz\d+\.[bhsdq]")
ZAREG = re.compile(r"\bza\d*|\bzt0\b")
HREG = re.compile(r"\bh\d+\b|\.\d*h\b")
GPR0 = re.compile(r"^[wx](?:\d+|zr)\b")
FP16_EXEMPT = mset("fcvt", "fcvtl", "fcvtl2", "fcvtn", "fcvtn2", "fcvtxn", "fcvtxn2")
CSSC_UNARY = mset("abs", "cnt", "ctz")
CSSC_MINMAX = mset("smax", "smin", "umax", "umin")


def classify(m, ops):
    """The extension instruction `m ops` needs, or None for the Armv8.0 base
    (A64 integer, FP and AdvSIMD)."""
    feat = SIMPLE.get(m)
    if feat in ("DotProd", "I8MM", "FHM", "BF16", "FAMINMAX", "LUT", "RDM") and ZREG.search(ops):
        return "SVE"
    if feat == "SME":
        return feat
    if ZAREG.search(ops) or "svcr" in ops.lower():
        return "SME"
    if ZREG.search(ops):
        return "SVE"
    if feat:
        if feat == "LRCPC" and "]," in ops:  # post-index forms
            return "LRCPC3"
        return feat
    if LSE.match(m):
        return "LSE"
    if LSE128.match(m):
        return "LSE128"
    if MOPS.match(m):
        return "MOPS"
    if m.startswith("bc."):
        return "HBC"
    if (m in CSSC_UNARY or m in CSSC_MINMAX) and GPR0.match(ops):
        return "CSSC"
    if (m.startswith("f") or m in ("scvtf", "ucvtf")) and m not in FP16_EXEMPT \
            and HREG.search(ops):
        return "FP16"
    if m in ("pmull", "pmull2") and ".1q" in ops:
        return "AES"  # PMULL is part of FEAT_PMULL, reported with AES
    if m.startswith("gcs"):
        return "GCS"
    if D128.match(m):
        return "D128/THE"
    if m == "dc":
        op = ops.split(",")[0].strip().lower()
        if op == "cvap":
            return "DPB"
        if op == "cvadp":
            return "DPB2"
        if op in ("gva", "gzva", "cgvac", "cgdvac", "cgvap", "cgdvap", "cgvadp",
                  "cgdvadp", "cigvac", "cigdvac"):
            return "MTE"
    if m == "stlr" and "#-" in ops:
        return "LRCPC3"
    return None


SYSREG_FEAT = {
    "rndr": "RNG", "rndrrs": "RNG", "tco": "MTE", "gcr_el1": "MTE", "ssbs": "SSBS",
    "dit": "DIT", "svcr": "SME", "svcrsm": "SME", "svcrza": "SME", "svcrsmza": "SME",
    "tpidr2_el0": "SME", "fpmr": "FP8",
}


# --- per file ---------------------------------------------------------------

def is_arm64_elf(path):
    try:
        with open(path, "rb") as f:
            head = f.read(20)
    except OSError:
        return False
    return (len(head) == 20 and head[:4] == b"\x7fELF" and head[4] == 2
            and int.from_bytes(head[18:20], "little") == EM_AARCH64)


def nm_functions(path, extra_args=()):
    out = subprocess.run([tool("llvm-nm"), "--defined-only", "--no-sort", *extra_args, path],
                         capture_output=True, text=True, errors="replace").stdout
    syms = []
    ifuncs = 0
    for line in out.splitlines():
        parts = line.split(maxsplit=2)
        if len(parts) == 3 and parts[1] in "TtWwi":
            try:
                syms.append((int(parts[0], 16), parts[2]))
            except ValueError:
                continue
            ifuncs += parts[1] == "i"
    return syms, ifuncs


def functions(path):
    """Sorted (address, name) of the file's functions and its ifunc count."""
    syms, ifuncs = nm_functions(path)
    d, i2 = nm_functions(path, ("-D",))
    syms += d
    ifuncs = max(ifuncs, i2)
    with tempfile.TemporaryDirectory() as tmp:
        blob = os.path.join(tmp, "dd.xz")
        r = subprocess.run([tool("llvm-objcopy"), "--dump-section=.gnu_debugdata=" + blob,
                            path, os.path.join(tmp, "out")], capture_output=True)
        if r.returncode == 0 and os.path.exists(blob):
            try:
                with open(blob, "rb") as f:
                    data = lzma.decompress(f.read())
                mini = os.path.join(tmp, "mini.elf")
                with open(mini, "wb") as f:
                    f.write(data)
                syms += nm_functions(mini)[0]
            except lzma.LZMAError:
                pass
    syms = sorted(set(s for s in syms if s[0]))
    return syms, ifuncs


LINE = re.compile(r"^\s*([0-9a-f]+):\s+([a-z][a-z0-9.]*)\b\s*(.*)$")
DATA = re.compile(r"^[0-9a-f]{2}(?: [0-9a-f]{2})+")  # bytes under a $d mapping symbol
ANNOTATION = re.compile(r"<[^>]*>")
NEAR = 2  # instructions either side checked for undecodable words


def instructions(path):
    """Yield (address, mnemonic, operands, suspect) for each decoded
    instruction. `suspect` marks one within NEAR instructions of a word that
    does not decode (or of udf): data in the code section, most likely."""
    # ART's .oat and .odex files mark their code with object symbols, which
    # -d prints as data; -D on .text decodes it.
    mode = ["-D", "-j", ".text"] if path.endswith((".oat", ".odex")) else ["-d"]
    proc = subprocess.Popen([tool("llvm-objdump"), *mode, "--no-show-raw-insn", path],
                            stdout=subprocess.PIPE, text=True, errors="replace",
                            stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    window = collections.deque()
    bad_until = -1
    index = 0
    for line in proc.stdout:
        mt = LINE.match(line)
        if not mt:
            if "<unknown>" in line:
                bad_until = index + NEAR
                for item in window:
                    item[3] = True
            continue
        addr, m, ops = mt.groups()
        if DATA.match(line.split(":", 1)[1].strip()):
            continue
        ops = ANNOTATION.sub("", ops.split("//", 1)[0]).strip()
        bad = m == "udf"
        if bad:
            for item in window:
                item[3] = True
            bad_until = index + NEAR
        window.append([int(addr, 16), m, ops, index <= bad_until])
        index += 1
        if len(window) > NEAR:
            yield tuple(window.popleft())
    while window:
        yield tuple(window.popleft())
    proc.wait(timeout=60)


def scan(path):
    syms, ifuncs = functions(path)
    addrs = [a for a, _ in syms]
    feats = collections.Counter()
    suspect = collections.Counter()
    funcs = collections.Counter()  # (feat, function)
    mnems = collections.Counter()
    sysregs = collections.Counter()  # (op, register)
    sysreg_funcs = collections.Counter()  # (op, register, function)
    insns = 0
    for a, m, ops, sus in instructions(path):
        insns += 1
        mnems[m] += 1
        feat = classify(m, ops)
        if m in ("mrs", "msr"):
            parts = [p.strip() for p in ops.split(",")]
            reg = (parts[1] if m == "mrs" else parts[0]).lower() if len(parts) > 1 else ops
            if not sus:
                sysregs[(m, reg)] += 1
                i = bisect.bisect_right(addrs, a) - 1
                sysreg_funcs[(m, reg, syms[i][1] if i >= 0 else "?")] += 1
            feat = SYSREG_FEAT.get(reg, feat)
        if feat:
            if sus:
                suspect[feat] += 1
                continue
            feats[feat] += 1
            i = bisect.bisect_right(addrs, a) - 1
            funcs[(feat, syms[i][1] if i >= 0 else "?")] += 1
    return {"insns": insns, "ifuncs": ifuncs, "feats": feats, "suspect": suspect,
            "funcs": funcs, "mnems": mnems, "sysregs": sysregs, "sysreg_funcs": sysreg_funcs}


def scan_one(args):
    root, rel = args
    try:
        return rel, scan(os.path.join(root, rel))
    except Exception as e:  # noqa: BLE001 - report and go on
        return rel, {"error": repr(e)}


def find_elves(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            p = os.path.join(dirpath, name)
            if not os.path.islink(p) and is_arm64_elf(p):
                yield os.path.relpath(p, root)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("root")
    ap.add_argument("--jobs", type=int, default=os.cpu_count())
    ap.add_argument("--json", help="write per-file results here")
    ap.add_argument("--mnemonics", help="write the mnemonic histogram here")
    ap.add_argument("--top", type=int, default=8)
    args = ap.parse_args()

    files = list(find_elves(args.root))
    print(f"{len(files)} arm64 ELF files", file=sys.stderr)
    results = {}
    with multiprocessing.Pool(args.jobs) as pool:
        for n, (rel, res) in enumerate(pool.imap_unordered(
                scan_one, [(args.root, f) for f in files], chunksize=1), 1):
            results[rel] = res
            if n % 100 == 0:
                print(f"  {n}/{len(files)}", file=sys.stderr, flush=True)

    total = collections.Counter()
    suspects = collections.Counter()
    per_file = collections.defaultdict(collections.Counter)
    per_func = collections.defaultdict(collections.Counter)
    mnems = collections.Counter()
    sysregs = collections.defaultdict(collections.Counter)
    insns = 0
    for rel, res in results.items():
        if "error" in res:
            print(f"error: {rel}: {res['error']}", file=sys.stderr)
            continue
        insns += res["insns"]
        suspects.update(res["suspect"])
        mnems.update(res["mnems"])
        for feat, n in res["feats"].items():
            total[feat] += n
            per_file[feat][rel] += n
        for (feat, fn), n in res["funcs"].items():
            per_func[feat][f"{rel}: {fn}"] += n
        for key, n in res["sysregs"].items():
            sysregs[key][rel] += n

    print(f"{len(results)} files, {insns} instructions\n")
    print(f"{'extension':22} {'instructions':>12} {'files':>6} {'next to data':>12}")
    for feat in sorted(set(total) | set(suspects), key=lambda f: -total[f]):
        print(f"{feat:22} {total[feat]:12} {len(per_file[feat]):6} {suspects[feat]:12}")
    for feat, _ in total.most_common():
        print(f"\n## {feat}")
        for rel, n in per_file[feat].most_common(args.top):
            print(f"  {n:8} {rel}")
        print("  functions:")
        for fn, n in per_func[feat].most_common(args.top):
            print(f"  {n:8} {fn}")
    print("\n## system registers")
    for (op, reg), files_ in sorted(sysregs.items(), key=lambda kv: -sum(kv[1].values())):
        top = ", ".join(f"{os.path.basename(f)} {n}" for f, n in files_.most_common(3))
        print(f"  {op} {reg:24} {sum(files_.values()):8} in {len(files_):4} files ({top})")

    if args.mnemonics:
        with open(args.mnemonics, "w") as f:
            for m, n in mnems.most_common():
                f.write(f"{n}\t{m}\n")
    if args.json:
        with open(args.json, "w") as f:
            json.dump({rel: {k: (v if not isinstance(v, collections.Counter)
                                 else {"|".join(x) if isinstance(x, tuple) else x: c
                                       for x, c in v.items()})
                             for k, v in res.items()} for rel, res in results.items()},
                      f)


if __name__ == "__main__":
    main()
