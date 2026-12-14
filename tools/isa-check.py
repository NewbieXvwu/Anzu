#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check a tools/isa-scan.py JSON report against tools/isa-expect.json.

    tools/isa-check.py REPORT EXPECTATIONS [--summary PATH] [--top N]

Exits 0 when every extension and system register in REPORT matches the
contract in EXPECTATIONS, and 1 with a readable listing of violating
extensions/registers, files and functions otherwise.
"""

import argparse
import collections
import fnmatch
import json
import sys


def matches_any(value, patterns):
    """Return True if value matches any glob pattern in patterns."""
    return any(fnmatch.fnmatchcase(value, pat) for pat in patterns)


def format_funcs(func_counts, top):
    if not func_counts:
        return "(no symbol)"
    shown = [f"{fn} ({n})" for fn, n in func_counts.most_common(top)]
    extra = len(func_counts) - len(shown)
    if extra > 0:
        shown.append(f"... +{extra} more")
    return ", ".join(shown)


def check_report(report, expect, top=5):
    """Validate report against expect.

    Returns (errors, ext_rows, sysreg_rows, stats).
    """
    ext_rules = expect.get("extensions", {})
    sysreg_rules = expect.get("sysregs", {})
    rewritten_regs = sysreg_rules.get("rewritten", {})
    native_regs = sysreg_rules.get("native", {})
    gated_regs = sysreg_rules.get("gated", {})

    errors = []

    total_files = 0
    total_insns = 0
    scan_errors = []

    ext_insns = collections.Counter()
    ext_suspect = collections.Counter()
    ext_files = collections.defaultdict(collections.Counter)
    ext_file_funcs = collections.defaultdict(
        lambda: collections.defaultdict(collections.Counter)
    )

    sysreg_insns = collections.Counter()
    sysreg_files = collections.defaultdict(collections.Counter)
    sysreg_file_funcs = collections.defaultdict(
        lambda: collections.defaultdict(collections.Counter)
    )

    for rel, res in sorted(report.items()):
        if "error" in res:
            scan_errors.append(f"{rel}: {res['error']}")
            continue
        total_files += 1
        total_insns += res.get("insns", 0)
        for feat, n in res.get("suspect", {}).items():
            ext_suspect[feat] += n
        for feat, n in res.get("feats", {}).items():
            if n <= 0:
                continue
            ext_insns[feat] += n
            ext_files[feat][rel] += n
        for key, n in res.get("funcs", {}).items():
            if n <= 0 or "|" not in key:
                continue
            feat, fn = key.split("|", 1)
            ext_file_funcs[feat][rel][fn] += n
        for key, n in res.get("sysregs", {}).items():
            if n <= 0 or "|" not in key:
                continue
            op, reg = key.split("|", 1)
            sysreg_insns[(op, reg)] += n
            sysreg_files[(op, reg)][rel] += n
        for key, n in res.get("sysreg_funcs", {}).items():
            if n <= 0:
                continue
            parts = key.split("|", 2)
            if len(parts) != 3:
                continue
            op, reg, fn = parts
            sysreg_file_funcs[(op, reg)][rel][fn] += n

    if scan_errors:
        errors.append(
            "Scanner failed on files:\n"
            + "\n".join(f"  - {e}" for e in scan_errors[:top])
        )

    ext_status = {}
    all_exts = sorted(
        set(ext_insns) | set(ext_rules),
        key=lambda f: (-ext_insns[f], f),
    )
    for feat in all_exts:
        n_insns = ext_insns[feat]
        files_map = ext_files[feat]
        rule = ext_rules.get(feat)
        if rule is None:
            if n_insns > 0:
                ext_status[feat] = "FAIL (unexpected)"
                lines = [
                    f"Extension {feat!r} is not listed in expectations "
                    f"({n_insns} instructions in {len(files_map)} files):"
                ]
                for rel, cnt in files_map.most_common(top):
                    fns = format_funcs(ext_file_funcs[feat][rel], top)
                    lines.append(f"  - {rel} ({cnt}): {fns}")
                if len(files_map) > top:
                    lines.append(f"  - ... +{len(files_map) - top} more files")
                errors.append("\n".join(lines))
            continue

        policy = rule.get("policy")
        if policy == "ungated":
            ext_status[feat] = "ok"
        elif policy == "never":
            if n_insns > 0:
                ext_status[feat] = "FAIL (forbidden)"
                lines = [
                    f"Extension {feat!r} has policy 'never', but found "
                    f"{n_insns} instructions in {len(files_map)} files:"
                ]
                for rel, cnt in files_map.most_common(top):
                    fns = format_funcs(ext_file_funcs[feat][rel], top)
                    lines.append(f"  - {rel} ({cnt}): {fns}")
                if len(files_map) > top:
                    lines.append(f"  - ... +{len(files_map) - top} more files")
                errors.append("\n".join(lines))
            else:
                ext_status[feat] = "ok"
        elif policy == "gated":
            allowed_files = rule.get("files", [])
            allowed_funcs = rule.get("funcs")
            bad_files = []
            bad_funcs = []
            for rel, cnt in files_map.most_common():
                if not matches_any(rel, allowed_files):
                    bad_files.append((rel, cnt, ext_file_funcs[feat][rel]))
                elif allowed_funcs is not None:
                    unmatched = collections.Counter({
                        fn: c
                        for fn, c in ext_file_funcs[feat][rel].items()
                        if not matches_any(fn, allowed_funcs)
                    })
                    if unmatched:
                        bad_funcs.append((rel, sum(unmatched.values()), unmatched))
            if bad_files or bad_funcs:
                ext_status[feat] = "FAIL (ungated)"
                lines = [
                    f"Extension {feat!r} has policy 'gated', but appeared outside "
                    f"allowlisted gated code:"
                ]
                for rel, cnt, fns in bad_files[:top]:
                    lines.append(
                        f"  - unexpected file {rel} ({cnt}): {format_funcs(fns, top)}"
                    )
                if len(bad_files) > top:
                    lines.append(f"  - ... +{len(bad_files) - top} more files")
                for rel, cnt, fns in bad_funcs[:top]:
                    lines.append(
                        f"  - unexpected function(s) in {rel} ({cnt}): {format_funcs(fns, top)}"
                    )
                if len(bad_funcs) > top:
                    lines.append(
                        f"  - ... +{len(bad_funcs) - top} more files with unexpected functions"
                    )
                errors.append("\n".join(lines))
            else:
                ext_status[feat] = "ok"
        else:
            ext_status[feat] = "FAIL (bad policy)"
            errors.append(
                f"Extension {feat!r} has invalid policy {policy!r} in expectations"
            )

    sysreg_rows = []
    for (op, reg), n_insns in sorted(
        sysreg_insns.items(), key=lambda kv: (-kv[1], kv[0])
    ):
        files_map = sysreg_files[(op, reg)]
        category = None
        status = "ok"
        if reg in rewritten_regs and op in rewritten_regs[reg]:
            category = "rewritten"
        elif reg in native_regs and op in native_regs[reg]:
            category = "native"
        elif reg in gated_regs and op in gated_regs[reg].get("ops", []):
            category = "gated"
            allowed_files = gated_regs[reg].get("files", [])
            allowed_funcs = gated_regs[reg].get("funcs")
            bad = []
            for rel, cnt in files_map.most_common():
                if not matches_any(rel, allowed_files):
                    bad.append((rel, cnt, sysreg_file_funcs[(op, reg)][rel]))
                elif allowed_funcs is not None:
                    unmatched = collections.Counter({
                        fn: c
                        for fn, c in sysreg_file_funcs[(op, reg)][rel].items()
                        if not matches_any(fn, allowed_funcs)
                    })
                    if unmatched:
                        bad.append((rel, sum(unmatched.values()), unmatched))
            if bad:
                status = "FAIL (ungated)"
                lines = [
                    f"System register '{op} {reg}' is gated, but appeared outside "
                    f"allowlisted gated code:"
                ]
                for rel, cnt, fns in bad[:top]:
                    lines.append(f"  - {rel} ({cnt}): {format_funcs(fns, top)}")
                if len(bad) > top:
                    lines.append(f"  - ... +{len(bad) - top} more files")
                errors.append("\n".join(lines))
        else:
            category = "unexpected"
            status = "FAIL (unexpected)"
            lines = [
                f"System register '{op} {reg}' is not in expectations "
                f"({n_insns} instructions in {len(files_map)} files):"
            ]
            for rel, cnt in files_map.most_common(top):
                fns = format_funcs(sysreg_file_funcs[(op, reg)][rel], top)
                lines.append(f"  - {rel} ({cnt}): {fns}")
            if len(files_map) > top:
                lines.append(f"  - ... +{len(files_map) - top} more files")
            errors.append("\n".join(lines))

        sysreg_rows.append({
            "op": op,
            "reg": reg,
            "category": category,
            "files": len(files_map),
            "insns": n_insns,
            "status": status,
        })

    ext_rows = []
    for feat in all_exts:
        if ext_insns[feat] == 0 and ext_status.get(feat, "ok") == "ok":
            continue
        ext_rows.append({
            "feat": feat,
            "policy": ext_rules.get(feat, {}).get("policy", "unexpected"),
            "files": len(ext_files[feat]),
            "insns": ext_insns[feat],
            "suspect": ext_suspect[feat],
            "status": ext_status.get(feat, "ok"),
        })

    stats = {
        "files": total_files,
        "insns": total_insns,
        "errors": len(errors),
    }
    return errors, ext_rows, sysreg_rows, stats


def render_markdown(ext_rows, sysreg_rows, stats, errors):
    lines = [
        "### ISA scan summary",
        "",
        f"Scanned **{stats['files']:,}** arm64 ELF files (**{stats['insns']:,}** instructions). "
        + ("**PASS**" if not errors else f"**FAIL** ({len(errors)} violation(s))"),
        "",
        "#### Extensions found",
        "",
        "| Extension | Policy | Files | Instructions | Next to data | Status |",
        "| --- | --- | ---: | ---: | ---: | --- |",
    ]
    for r in ext_rows:
        lines.append(
            f"| {r['feat']} | {r['policy']} | {r['files']:,} | {r['insns']:,} | {r['suspect']:,} | {r['status']} |"
        )
    lines.extend([
        "",
        "#### System registers",
        "",
        "| Access | Category | Files | Instructions | Status |",
        "| --- | --- | ---: | ---: | --- |",
    ])
    for r in sysreg_rows:
        lines.append(
            f"| `{r['op']} {r['reg']}` | {r['category']} | {r['files']:,} | {r['insns']:,} | {r['status']} |"
        )
    if errors:
        lines.extend(["", "#### Violations", "", "```text"])
        lines.extend(errors)
        lines.append("```")
    lines.append("")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("report", help="JSON report produced by tools/isa-scan.py --json")
    ap.add_argument("expectations", help="Expectations JSON file (e.g. tools/isa-expect.json)")
    ap.add_argument("--summary", help="Append a Markdown summary table to this path")
    ap.add_argument("--top", type=int, default=8, help="Max files/functions listed per violation")
    args = ap.parse_args()

    with open(args.report) as f:
        report = json.load(f)
    with open(args.expectations) as f:
        expect = json.load(f)

    errors, ext_rows, sysreg_rows, stats = check_report(report, expect, top=args.top)
    md = render_markdown(ext_rows, sysreg_rows, stats, errors)

    if args.summary:
        with open(args.summary, "a") as f:
            f.write(md)

    print(md)
    if errors:
        print("\nISA contract check FAILED:\n", file=sys.stderr)
        for e in errors:
            print(e, file=sys.stderr)
            print(file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
