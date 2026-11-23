"""
Targeted queries against the already-built x64 gadget set, to answer the
two open design questions before writing the chain builder: how to set
rax=59 (execve's syscall number) without a null byte and with no `inc`
gadget available, and whether rdi/rsi/rdx can be set independently or are
entangled the way ebx/ecx were on the 32-bit binary.
"""
from pwn import ELF
from gadgets import find_gadgets

BINARY = '../../targets/vuln3-64'


def main():
    elf = ELF(BINARY, checksec=False)
    g = find_gadgets(elf)

    for reg in ('rdi', 'rsi', 'rdx', 'rax'):
        standalone = [e for e in g['popn'] if e['regs'] == [reg]]
        print(f"standalone pop {reg}: {len(standalone)} "
              f"(example: {standalone[0] if standalone else None})")

    combo = [e for e in g['popn']
             if {'rdi', 'rsi', 'rdx'}.issubset(set(e['regs']))]
    print(f"\ncombo covering rdi+rsi+rdx together: {len(combo)}")
    if combo:
        print(f"  shortest: {min(combo, key=lambda e: len(e['regs']))}")

    print(f"\nfull write list ({len(g['write'])} entries):")
    seen = set()
    for e in g['write']:
        key = (e['dst'], e['src'])
        if key not in seen:
            seen.add(key)
            print(f"  dst={e['dst']}, src={e['src']}")

    print(f"\nxor_self registers available: "
          f"{sorted(set(e['reg'] for e in g['xor_self']))}")


if __name__ == '__main__':
    main()
