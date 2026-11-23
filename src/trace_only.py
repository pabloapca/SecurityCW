"""One-off: rebuild (without running) the chain for each given seed and
print its full gadget trace, to compare gadget choices between a FAILING
seed and a PASSING one. Fixes the describe_trace bug from
polymorphism_test.py (int80 is a bare address, not a dict)."""
import os
import random
import sys

from execve_chain import build_execve_chain

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
BINARY = os.path.abspath(os.path.join(SCRIPT_DIR, '..', 'targets', 'vuln3-32'))
COMMAND = '/bin//sh'
DATA_ADDR = 0x080da060


def describe_trace(trace):
    lines = []
    for role, gadget in trace:
        if isinstance(gadget, list):
            lines.append(f"    {role:12s} {[hex(a) for a in gadget]}")
        elif isinstance(gadget, dict):
            addr = gadget['addr']
            if 'dst' in gadget and 'src' in gadget:
                extra = f"dst={gadget['dst']} src={gadget['src']}"
            elif 'regs' in gadget:
                extra = f"regs={gadget['regs']}"
            elif 'reg' in gadget:
                extra = f"reg={gadget['reg']}"
            else:
                extra = ''
            lines.append(f"    {role:12s} @ 0x{addr:08x}  {extra}")
        else:
            lines.append(f"    {role:12s} @ 0x{gadget:08x}")
    return '\n'.join(lines)


seeds = [int(s) for s in sys.argv[1:]] or [0, 5, 7, 13, 22]
for seed in seeds:
    rng = random.Random(seed)
    trace = []
    build_execve_chain(BINARY, COMMAND, DATA_ADDR, rng=rng, trace=trace)
    print(f"seed {seed}:")
    print(describe_trace(trace))
    print()
