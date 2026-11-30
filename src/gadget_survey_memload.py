"""
M4 general-encoder feasibility, phase 2: does vuln3-32 have any
'mov reg, [reg2]' (memory-load) gadgets targeting ebx, ecx or edx?

Phase 1 (gadget_survey.py) found no register-to-register transfer out of
eax into ebx/ecx/edx, which blocks the direct version of the general
null-byte-free immediate encoder. This checks the proposed workaround:
build the value in eax, write it to a free .data address with the
existing write-what-where gadget, then load it back into the target
register via a memory-read gadget instead of a register-to-register
move. Static only: scans the binary's own gadget candidates, builds
nothing, runs nothing.
"""
import os
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_MEM
from pwn import ELF

MAX_GADGET_LEN = 8
_GPR32 = {'eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp'}

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
BINARY = os.path.abspath(os.path.join(SCRIPT_DIR, '..', 'targets', 'vuln3-32'))


def _executable_segments(elf):
    for seg in elf.segments:
        if seg.header.p_type == 'PT_LOAD' and (seg.header.p_flags & 1):
            yield seg.header.p_vaddr, seg.data()


def find_mov_from_mem(elf):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    results = []
    for vaddr, data in _executable_segments(elf):
        for i, b in enumerate(data):
            if b != 0xc3:
                continue
            start = max(0, i - MAX_GADGET_LEN)
            chunk = data[start:i + 1]
            for j in range(len(chunk) - 1):
                insns = list(md.disasm(chunk[j:], vaddr + start + j))
                if not insns or insns[-1].address != vaddr + i:
                    continue
                if insns[-1].mnemonic != 'ret':
                    continue
                body = insns[:-1]
                if len(body) != 1:
                    continue
                ins = body[0]
                if ins.mnemonic != 'mov' or len(ins.operands) != 2:
                    continue
                dst, src = ins.operands
                if dst.type != X86_OP_REG or src.type != X86_OP_MEM:
                    continue
                if src.mem.index != 0 or src.mem.disp != 0:
                    continue
                dst_name = ins.reg_name(dst.reg)
                base_name = ins.reg_name(src.mem.base) if src.mem.base else None
                if dst_name not in _GPR32 or base_name not in _GPR32:
                    continue
                results.append((vaddr + start + j, dst_name, base_name))
    return results


def _distinct_pairs(entries):
    return sorted({(dst, src) for _, dst, src in entries})


def main():
    elf = ELF(BINARY, checksec=False)
    results = find_mov_from_mem(elf)
    pairs = _distinct_pairs(results)
    print(f'mov reg,[reg2] (zero-displacement) candidates found: {len(results)}')
    print(f'distinct (dst, src) register pairs: {len(pairs)}')
    for dst, src in pairs:
        print(f'  mov {dst}, [{src}]')
    targets = [p for p in pairs if p[0] in ('ebx', 'ecx', 'edx')]
    print()
    if targets:
        print('usable for the memory-routing workaround (dst in ebx/ecx/edx):')
        for dst, src in targets:
            print(f'  mov {dst}, [{src}]')
    else:
        print('none of these target ebx, ecx or edx; the workaround is not '
              'achievable on this binary either')


if __name__ == '__main__':
    main()
