#!/usr/bin/env python3
"""H4 mutation testing of the QOP Core patch.

  mutate.py list  <core_dir> <base_commit>             print every mutant (id, file, line, operator, before, after)
  mutate.py apply <core_dir> <base_commit> <id>         apply one mutant in place (git checkout restores)

Mutants are made only on lines the QOP patch added (git diff base..HEAD), in the consensus and policy sources.
Operators: relational and equality flips, && <-> ||, negated if-conditions, integer constants +-1, return true <->
false, set_success <-> set_error, and removed `return set_error(...)` early exits (the line becomes a no-op).
Comments, includes and log strings are skipped."""
import re
import subprocess
import sys

FILES = ["src/script/interpreter.cpp", "src/validation.cpp", "src/policy/policy.cpp", "src/script/sigcache.cpp",
         "src/secp256k1/src/modules/schnorrsig/main_impl.h"]


def added_lines(core, base):
    out = []
    for f in FILES:
        diff = subprocess.run(["git", "-C", core, "diff", "-U0", base, "HEAD", "--", f], capture_output=True, text=True).stdout
        ln = None
        for line in diff.splitlines():
            m = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", line)
            if m:
                ln = int(m.group(1))
                continue
            if ln is None or line.startswith("+++"):
                continue
            if line.startswith("+"):
                out.append((f, ln, line[1:]))
                ln += 1
    return out


def code_part(s):
    """Split off // comments; leave string literals alone by refusing lines with quotes in the code part."""
    i = s.find("//")
    return (s, "") if i < 0 else (s[:i], s[i:])


OPS = [
    (r"(?<![<>=!])==(?!=)", "!="), (r"!=", "=="),
    (r"(?<![<>-])<=", "<"), (r"(?<![<>-])>=", ">"),
    (r"(?<![<>=-])<(?![<=])", "<="), (r"(?<![<>=-])>(?![>=])", ">="),
    (r"&&", "||"), (r"\|\|", "&&"),
    (r"\breturn true;", "return false;"), (r"\breturn false;", "return true;"),
]


def mutants(core, base):
    res = []
    for f, ln, text in added_lines(core, base):
        code, comment = code_part(text)
        s = code.strip()
        if not s or s.startswith(("#", "/*", "*", "//")) or '"' in code or "template" in s or "LogPrint" in s:
            continue
        for pat, rep in OPS:
            for m in re.finditer(pat, code):
                if pat.startswith("(?<![<>=-])<") and ("std::" in code[max(0, m.start() - 20):m.start()] or "<const" in code[m.start():m.start() + 7] or re.match(r"<\w", code[m.start():])):
                    continue          # template brackets, not comparisons
                if pat.startswith("(?<![<>=-])>") and (code[max(0, m.start() - 1)] in "-" or re.search(r"\w>$", code[:m.end()]) and "<" in code[:m.start()] and code[:m.start()].count("<") > code[:m.start()].count(">")):
                    continue
                res.append((f, ln, f"{pat}->{rep}", code[:m.start()] + rep + code[m.end():] + comment))
        for m in re.finditer(r"(?<![\w.])(\d+)(?![\w.])", code):
            v = int(m.group(1))
            if v > 100000:
                continue
            for nv in (v + 1, v - 1):
                if nv < 0:
                    continue
                res.append((f, ln, f"const {v}->{nv}", code[:m.start()] + str(nv) + code[m.end():] + comment))
        for m in re.finditer(r"0x([0-9a-fA-F]{2})\b", code):
            v = int(m.group(1), 16)
            nv = (v + 1) & 0xff
            res.append((f, ln, f"hex {m.group(0)}->0x{nv:02x}", code[:m.start()] + f"0x{nv:02x}" + code[m.end():] + comment))
        m = re.match(r"(\s*)if \((.*)\) (return set_error\(.*\);)\s*$", code)
        if m:
            res.append((f, ln, "drop early error", m.group(1) + "if (false) " + m.group(3) + comment))
        m = re.match(r"(\s*)if \((.*)\) (return .*;)\s*$", code)
        if m:
            res.append((f, ln, "negate if", m.group(1) + "if (!(" + m.group(2) + ")) " + m.group(3) + comment))
        if "return set_success(serror);" in code:
            res.append((f, ln, "success->error", code.replace("return set_success(serror);", "return set_error(serror, SCRIPT_ERR_UNKNOWN_ERROR);") + comment))
    return res


def main():
    cmd, core, base = sys.argv[1], sys.argv[2], sys.argv[3]
    ms = mutants(core, base)
    if cmd == "list":
        for i, (f, ln, op, new) in enumerate(ms):
            print(f"{i}\t{f}:{ln}\t{op}\t{new.strip()[:150]}")
    elif cmd == "apply":
        i = int(sys.argv[4])
        f, ln, op, new = ms[i]
        p = f"{core}/{f}"
        lines = open(p).read().split("\n")
        lines[ln - 1] = new
        open(p, "w").write("\n".join(lines))
        print(f"applied {i} {f}:{ln} {op}")


if __name__ == "__main__" and sys.argv[1] in ("list", "apply"):
    main()


def sample(core, base, seed=20261213, n_ops=40, n_const=40):
    import random
    ms = mutants(core, base)
    always, ops, consts = [], [], []
    for i, (f, ln, op, new) in enumerate(ms):
        if op in ("drop early error", "negate if", "success->error") or op.startswith(r"\breturn"):
            always.append(i)
        elif op.startswith(("const", "hex")):
            consts.append(i)
        else:
            ops.append(i)
    r = random.Random(seed)
    picked = always + r.sample(ops, min(n_ops, len(ops))) + r.sample(consts, min(n_const, len(consts)))
    r.shuffle(picked)          # run order is random, so a run stopped early is still a fair sample
    return picked


if __name__ == "__main__" and sys.argv[1] == "sample":
    for i in sample(sys.argv[2], sys.argv[3]):
        print(i)
