"""Rebuild all 40 seeds' chains (no binary execution) and check, per role,
whether any gadget address used by a known-failing seed is NEVER used by
any known-passing seed -- i.e. is there a single bad gadget, or is this a
combination/coincidence failure."""
import os
import random

from execve_chain import build_execve_chain

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
BINARY = os.path.abspath(os.path.join(SCRIPT_DIR, '..', 'targets', 'vuln3-32'))
COMMAND = '/bin//sh'
DATA_ADDR = 0x080da060
N = 40

FAILING = {11, 18, 22}


def addr_of(g):
    if isinstance(g, list):
        return tuple(g)
    if isinstance(g, dict):
        return g['addr']
    return g


per_role_passing = {}
per_role_failing = {}

for seed in range(N):
    rng = random.Random(seed)
    trace = []
    build_execve_chain(BINARY, COMMAND, DATA_ADDR, rng=rng, trace=trace)
    bucket = per_role_failing if seed in FAILING else per_role_passing
    for role, g in trace:
        a = addr_of(g)
        bucket.setdefault(role, set()).add(a)

print("Roles where a failing seed used an address NEVER seen in any passing seed:\n")
found_any = False
for role in per_role_failing:
    only_failing = per_role_failing[role] - per_role_passing.get(role, set())
    if only_failing:
        found_any = True
        shown = [hex(a) if isinstance(a, int) else a for a in only_failing]
        print(f"{role}: {shown}")

if not found_any:
    print("(none -- every gadget used by a failing seed is also used "
          "successfully by at least one passing seed)")
