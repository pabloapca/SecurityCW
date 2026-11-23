"""
M8 stretch goal: polymorphism check for src/x64/execve_chain.py.

Unlike src/polymorphism_test.py (M2) and src/shellcode_polymorphism_test.py
/src/exit_polymorphism_test.py (M4), this harness does NOT attempt to
actually build-and-run a working chain against the binary. That's not an
oversight: M5 already found (claude/project_log.md, 2026-11-19/23 entry)
that vuln3-64 is a non-PIE binary loaded entirely under 2^32, so every
single address in it -- including every address in its .data region --
has a structurally-guaranteed null byte in the upper 4 bytes of its 8-byte
representation. build_execve_chain's own null-byte guard on the
write-destination address therefore raises ChainError on the very first
write, for ANY data_addr, on EVERY seed -- deterministically, not as a
function of which gadgets get chosen. Gadget-choice randomization cannot
route around this (choosing a different gadget doesn't change whether an
address has a null byte in it); only M5's stack-pivot technique does, and
reworking the pivot exploit's data writes to be polymorphic was explicitly
out of scope for this stretch goal.

What this harness verifies instead: that the randomization itself is
genuinely diverse across seeds, by tracing every gadget selected before
the write loop that hits the null-byte wall (write, pop_rdx, pop_rax,
xor_rax, pop_rdi, pop_rsi, pop_rdx_final, syscall), and that the wall is
hit for the SAME reason on every seed (confirming it's structural, not a
seed-dependent bug).
"""
import hashlib
import os
import random
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)

from execve_chain import build_execve_chain, ChainError

BINARY = os.path.abspath(os.path.join(SCRIPT_DIR, '..', '..', 'targets', 'vuln3-64'))
COMMAND = '/bin//sh'
DATA_ADDR = 0x6b90e0
N = 40


def trace_key(trace):
    parts = []
    for role, g in trace:
        if g is None:
            parts.append(f"{role}=None")
        else:
            parts.append(f"{role}=0x{g['addr']:x}")
    return '|'.join(parts)


def main():
    reasons = set()
    traces = {}

    for seed in range(N):
        rng = random.Random(seed)
        trace = []
        try:
            build_execve_chain(BINARY, COMMAND, DATA_ADDR, rng=rng, trace=trace)
            print(f"seed {seed:3d}: UNEXPECTED -- chain built with no ChainError "
                  f"(this would mean the structural null-byte blocker is gone -- "
                  f"investigate, don't assume success)")
        except ChainError as e:
            reasons.add(str(e))

        key = trace_key(trace)
        traces.setdefault(key, []).append(seed)
        print(f"seed {seed:3d}: trace hash={hashlib.sha256(key.encode()).hexdigest()[:12]} "
              f"roles_before_wall={len(trace)}")

    print()
    print(f"{len(traces)}/{N} distinct gadget-selection traces before the null-byte wall")
    print(f"distinct ChainError reasons seen: {len(reasons)}")
    for r in reasons:
        print(f"  {r}")
    if len(reasons) == 1 and len(traces) > 1:
        print()
        print("Confirms: the structural blocker (every address on this binary "
              "contains a null byte) fires identically regardless of which "
              "gadgets were chosen -- gadget-choice diversity is real and "
              "working, but cannot by itself make this binary exploitable "
              "via the plain chain builder. Matches M5's own finding.")


if __name__ == '__main__':
    main()
