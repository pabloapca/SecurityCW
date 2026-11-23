"""
M5 / x86-64 gadget finder, adapted from src/gadgets.py.

Same technique (search backward from every byte that could end a gadget,
Shacham 2007), with the architecture-specific parts changed:
  - CS_MODE_64 instead of CS_MODE_32.
  - Looks for the `syscall` instruction (bytes 0f 05) instead of
    `int 0x80` (cd 80) -- the x86-64 syscall mechanism is a dedicated
    instruction, not a software interrupt.
  - General-purpose pop/xor/write/mov-reg gadgets now operate over the
    64-bit register set (including r8-r15), not just
    eax/ebx/ecx/edx/esi/edi.
  - `inc` gadgets are captured generically for whichever register they
    target; this binary turned out to have none at all (x86-64 doesn't
    have the single-byte INC r32 opcode -- those byte values became REX
    prefixes), so `neg`/`not` are also captured as alternative ways to
    build a small positive value in a register without a literal
    null-byte-laden immediate: zero the register, pop a null-byte-free
    negative value, then neg/not it into the target.
"""
import re
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_REG, X86_OP_MEM

MAX_GADGET_LEN = 10


def _executable_segments(elf):
    segs = []
    for seg in elf.segments:
        h = seg.header
        if h['p_type'] == 'PT_LOAD' and (h['p_flags'] & 1):  # PF_X
            segs.append((h['p_vaddr'], elf.read(h['p_vaddr'], h['p_memsz'])))
    return segs


def find_gadgets(elf):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True

    found = {'popn': [], 'xor_self': [], 'write': [], 'inc': [], 'neg': [],
             'not': [], 'syscall': [], 'mov_reg': []}

    for base, data in _executable_segments(elf):
        for m in re.finditer(b'\x0f\x05', data):
            found['syscall'].append(base + m.start())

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
                if not body:
                    continue

                if all(i.mnemonic == 'pop' and len(i.operands) == 1
                       and i.operands[0].type == X86_OP_REG for i in body):
                    regs = [md.reg_name(i.operands[0].reg) for i in body]
                    if 'rsp' not in regs:
                        found['popn'].append({'addr': base + start, 'regs': regs})
                    continue

                if len(body) != 1:
                    continue
                ins = body[0]
                if ins.mnemonic == 'xor' and len(ins.operands) == 2 \
                     and ins.operands[0].type == X86_OP_REG \
                     and ins.operands[1].type == X86_OP_REG \
                     and ins.operands[0].reg == ins.operands[1].reg:
                    reg = md.reg_name(ins.operands[0].reg)
                    found['xor_self'].append({'addr': base + start, 'reg': reg})
                elif ins.mnemonic == 'inc' and len(ins.operands) == 1 \
                     and ins.operands[0].type == X86_OP_REG:
                    reg = md.reg_name(ins.operands[0].reg)
                    found['inc'].append({'addr': base + start, 'reg': reg})
                elif ins.mnemonic == 'neg' and len(ins.operands) == 1 \
                     and ins.operands[0].type == X86_OP_REG:
                    reg = md.reg_name(ins.operands[0].reg)
                    found['neg'].append({'addr': base + start, 'reg': reg})
                elif ins.mnemonic == 'not' and len(ins.operands) == 1 \
                     and ins.operands[0].type == X86_OP_REG:
                    reg = md.reg_name(ins.operands[0].reg)
                    found['not'].append({'addr': base + start, 'reg': reg})
                elif ins.mnemonic == 'mov' and len(ins.operands) == 2 \
                     and ins.operands[0].type == X86_OP_MEM \
                     and ins.operands[1].type == X86_OP_REG \
                     and ins.operands[0].mem.base != 0 \
                     and ins.operands[0].mem.disp == 0 \
                     and ins.operands[0].mem.index == 0:
                    dst_reg = md.reg_name(ins.operands[0].mem.base)
                    src_reg = md.reg_name(ins.operands[1].reg)
                    found['write'].append({'addr': base + start, 'dst': dst_reg, 'src': src_reg})
                elif ins.mnemonic == 'mov' and len(ins.operands) == 2 \
                     and ins.operands[0].type == X86_OP_REG \
                     and ins.operands[1].type == X86_OP_REG:
                    dst_reg = md.reg_name(ins.operands[0].reg)
                    src_reg = md.reg_name(ins.operands[1].reg)
                    found['mov_reg'].append({'addr': base + start, 'dst': dst_reg, 'src': src_reg})

    return found


if __name__ == '__main__':
    import sys
    from pwn import ELF

    binary = sys.argv[1] if len(sys.argv) > 1 else '../../targets/vuln3-64'
    elf = ELF(binary, checksec=False)
    gadgets = find_gadgets(elf)
    for k, v in gadgets.items():
        print(f"{k}: {len(v)} found")
        for entry in v[:8]:
            print(f"  {entry}")
