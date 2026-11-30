"""
M8: deeper polymorphism evaluation metrics for the three existing 32-bit
targets (M2 execve chain, M4 execve shellcode, M4 exit shellcode).

The existing harnesses (polymorphism_test.py, shellcode_polymorphism_test.py,
exit_polymorphism_test.py) already report distinct-byte-variant counts,
functional-success counts, and one fixed 8-byte window's reappearance rate.
This adds three further metrics, from the same 40 fixed seeds (0..39) via
the same rng=random.Random(seed) + trace=[] mechanism, without re-running
anything against the real binary -- these only need the generated chain
bytes and gadget traces, not an actual exploit run:

1. Sliding-window signature distribution: every 8-byte window of variant 0's
   chain, checked against every one of the other 39 variants' own 8-byte
   windows, reporting min/median/mean/max reappearance count and the
   fraction of windows that appear in no other variant at all. A fuller
   picture than the single fixed-window check the existing harnesses use,
   since a signature scanner isn't limited to checking only one offset.
2. Distinct gadgets per role: every (role, gadget) pick recorded in each
   variant's trace, grouped by role, counted as distinct addresses across
   all 40 variants. Shows which roles actually contribute diversity and
   which are stuck on a single candidate.
3. Chain length: mean and standard deviation of total chain length in
   bytes across the 40 variants.

Does not modify or re-run anything from the existing three harnesses.
"""
import os
import random
import statistics

from execve_chain import build_execve_chain, ChainError
from shellcode_to_rop import shellcode_to_rop
from shellcode_demo import build_shellcode, DATA
from exit_demo import build_exit_shellcode, EXIT_CODE_WORD

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
BINARY = os.path.abspath(os.path.join(SCRIPT_DIR, '..', 'targets', 'vuln3-32'))

COMMAND = '/bin//sh'
DATA_ADDR = 0x080da060
N = 40
WINDOW = 8


def _addrs_of(value):
    """Pull out every gadget address recorded in one trace entry's value,
    whatever shape it is: a gadget dict (has 'addr'), a bare address (the
    int80/inc_eax-in-execve_chain roles store raw ints, not dicts), a list
    of either (e.g. execve_chain's inc_eax_x11 role, eleven picks in one
    entry), or None (a role that legitimately found nothing -- doesn't
    happen on this binary, handled rather than assumed away)."""
    if value is None:
        return []
    if isinstance(value, dict):
        return [value['addr']]
    if isinstance(value, int):
        return [value]
    if isinstance(value, list):
        out = []
        for v in value:
            out.extend(_addrs_of(v))
        return out
    raise TypeError(f"unrecognized trace value type: {type(value)!r}")


def generate_variants(build_one):
    """build_one(rng, trace) -> chain bytes, or raises ChainError. Returns
    (chains, traces), both dicts keyed by seed, skipping any seed that
    fails (none are expected to, on this binary, for any of the three
    targets -- defensive, matching the existing harnesses)."""
    chains = {}
    traces = {}
    for seed in range(N):
        rng = random.Random(seed)
        trace = []
        try:
            chain = build_one(rng, trace)
        except ChainError as e:
            print(f"  seed {seed}: ChainError: {e}")
            continue
        chains[seed] = chain
        traces[seed] = trace
    return chains, traces


def chain_windows(chain, size=WINDOW):
    return [chain[i:i + size] for i in range(len(chain) - size + 1)]


def sliding_window_stats(chains):
    seeds = sorted(chains)
    base = chains[seeds[0]]
    base_windows = chain_windows(base)
    other_window_sets = [set(chain_windows(chains[s])) for s in seeds[1:]]

    reappear_counts = [
        sum(1 for s in other_window_sets if w in s)
        for w in base_windows
    ]
    n_unique = sum(1 for c in reappear_counts if c == 0)
    return {
        'num_windows': len(reappear_counts),
        'min': min(reappear_counts),
        'median': statistics.median(reappear_counts),
        'mean': statistics.mean(reappear_counts),
        'max': max(reappear_counts),
        'unique_fraction': n_unique / len(reappear_counts),
    }


def distinct_gadgets_per_role(traces):
    by_role = {}
    for trace in traces.values():
        for role, value in trace:
            by_role.setdefault(role, set()).update(_addrs_of(value))
    return {role: len(addrs) for role, addrs in sorted(by_role.items())}


def chain_length_stats(chains):
    lengths = [len(c) for c in chains.values()]
    return {
        'mean': statistics.mean(lengths),
        'stdev': statistics.stdev(lengths) if len(lengths) > 1 else 0.0,
    }


def report(label, chains, traces):
    print(f"=== {label} ===")
    print(f"{len(chains)}/{N} variants built")

    sw = sliding_window_stats(chains)
    print(f"\nSliding-window ({WINDOW}-byte) reappearance across "
          f"{sw['num_windows']} windows of variant 0, against the other "
          f"{len(chains) - 1} variants:")
    print(f"  min={sw['min']}  median={sw['median']}  "
          f"mean={sw['mean']:.2f}  max={sw['max']}")
    print(f"  {sw['unique_fraction']*100:.1f}% of windows appear in no "
          f"other variant")

    print(f"\nDistinct gadgets per role, across all {len(chains)} variants:")
    for role, count in distinct_gadgets_per_role(traces).items():
        print(f"  {role}: {count} distinct address(es)")

    cl = chain_length_stats(chains)
    print(f"\nChain length: mean={cl['mean']:.1f} bytes, "
          f"stdev={cl['stdev']:.2f} bytes")
    print()


def main():
    chains, traces = generate_variants(
        lambda rng, trace: build_execve_chain(
            BINARY, COMMAND, DATA_ADDR, rng=rng, trace=trace))
    report("M2 execve chain", chains, traces)

    shell_shellcode = build_shellcode(DATA)
    chains, traces = generate_variants(
        lambda rng, trace: shellcode_to_rop(
            BINARY, shell_shellcode, rng=rng, trace=trace))
    report("M4 execve shellcode", chains, traces)

    exit_shellcode = build_exit_shellcode(EXIT_CODE_WORD)
    chains, traces = generate_variants(
        lambda rng, trace: shellcode_to_rop(
            BINARY, exit_shellcode, rng=rng, trace=trace))
    report("M4 exit shellcode", chains, traces)


if __name__ == '__main__':
    main()
