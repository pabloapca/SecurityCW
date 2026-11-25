"""
Step 0 survey for the M4 null-byte-free immediate encoder spec.

Throwaway script: does NOT modify gadgets.py. Scans vuln3-32 directly for
the extra gadget classes the general encoder needs (neg; xor reg,reg2 with
two different registers; add reg,reg2; sub reg,reg2), per register, and
reports what's actually there. mov reg,reg2 is already collected by
gadgets.py's own find_gadgets, so this reuses that instead of re-deriving
it.

Results are collapsed to distinct (dst, src) register pairs rather than
raw addresses: this is a statically-linked binary, so the same compiled
routine's epilogue shows up at many addresses with identical semantics,
and a raw count would bury the real signal (how many genuinely different
register combinations exist) under duplication.
"""
import re
from collections import defaultdict

from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG
from pwn import ELF

from gadgets import _executable_segments, find_gadgets, MAX_GADGET_LEN

BINARY = '../targets/vuln3-32'

_GPR32 = {'eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp'}


def survey(elf):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True

    neg = defaultdict(list)
    xor_reg = []
    add_reg = []
    sub_reg = []

    for base, data in _executable_segments(elf):
        for m in re.finditer(b'\xc3', data):
            ret_off = m.start()
            for back in range(1, MAX_GADGET_LEN + 1):
                start = ret_off - back
                if start < 0:
                    break
                chunk = data[start:ret_off + 1]
                insns = list(md.disasm(chunk, base + start))
                if not insns:
                    continue
                if insns[-1].address + insns[-1].size != base + ret_off + 1:
                    continue
                if insns[-1].mnemonic != 'ret':
                    continue
                body = insns[:-1]
                if len(body) != 1:
                    continue
                ins = body[0]
                ops = ins.operands

                if ins.mnemonic == 'neg' and len(ops) == 1 \
                        and ops[0].type == X86_OP_REG:
                    reg = md.reg_name(ops[0].reg)
                    neg[reg].append(base + start)

                elif ins.mnemonic == 'xor' and len(ops) == 2 \
                        and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG \
                        and ops[0].reg != ops[1].reg:
                    dst = md.reg_name(ops[0].reg)
                    src = md.reg_name(ops[1].reg)
                    xor_reg.append({'addr': base + start, 'dst': dst, 'src': src})

                elif ins.mnemonic == 'add' and len(ops) == 2 \
                        and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG:
                    dst = md.reg_name(ops[0].reg)
                    src = md.reg_name(ops[1].reg)
                    add_reg.append({'addr': base + start, 'dst': dst, 'src': src})

                elif ins.mnemonic == 'sub' and len(ops) == 2 \
                        and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG:
                    dst = md.reg_name(ops[0].reg)
                    src = md.reg_name(ops[1].reg)
                    sub_reg.append({'addr': base + start, 'dst': dst, 'src': src})

    return neg, xor_reg, add_reg, sub_reg


def _distinct_pairs(entries):
    by_pair = defaultdict(list)
    for g in entries:
        if g['dst'] not in _GPR32 or g['src'] not in _GPR32:
            continue
        by_pair[(g['dst'], g['src'])].append(g['addr'])
    return sorted(by_pair.items(), key=lambda kv: -len(kv[1]))


def _print_pairs(label, pairs):
    print(f"{label}, distinct 32-bit register pairs:")
    if pairs:
        for (dst, src), addrs in pairs:
            print(f"  {dst}, {src}: {len(addrs)} candidate(s), e.g. {hex(addrs[0])}")
    else:
        print("  none found (32-bit)")


def main():
    elf = ELF(BINARY, checksec=False)
    gadgets = find_gadgets(elf)
    neg, xor_reg, add_reg, sub_reg = survey(elf)

    print("neg <reg> ; ret, per register:")
    if neg:
        for reg, addrs in sorted(neg.items()):
            print(f"  {reg}: {len(addrs)} candidate(s), e.g. {hex(addrs[0])}")
    else:
        print("  none found")
    print()

    _print_pairs("xor <dst>, <src> ; ret (dst != src)", _distinct_pairs(xor_reg))
    print()
    _print_pairs("add <dst>, <src> ; ret", _distinct_pairs(add_reg))
    print()
    _print_pairs("sub <dst>, <src> ; ret", _distinct_pairs(sub_reg))
    print()
    _print_pairs("mov <dst>, <src> ; ret (gadgets.py's mov_reg)",
                 _distinct_pairs(gadgets['mov_reg']))


if __name__ == '__main__':
    main()
