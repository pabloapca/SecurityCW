"""
Minimal x86 gadget finder using Capstone.

Scans the executable segments of an ELF for short instruction
sequences ending in a plain `ret` (0xc3), by disassembling backwards
from every ret byte and keeping whichever start offset decodes
cleanly with no overlap. This is the standard "search back from ret"
technique (Shacham, 2007), the same idea ROPgadget itself uses.

Gadget shapes we look for:
  pop <reg> [; pop <reg> ...] ; ret    (one or more consecutive pops,
                                         never one that pops esp)
  xor <reg>, <reg> ; ret
  mov dword ptr [<reg>], <reg> ; ret   (write-what-where)
  mov <reg>, <reg> ; ret               (register-to-register copy)
  inc eax ; ret
  int 0x80                             (no ret needed, it's the last step)
"""
import re
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_MEM

MAX_GADGET_LEN = 8


def _executable_segments(elf):
    segs = []
    for seg in elf.segments:
        h = seg.header
        if h['p_type'] == 'PT_LOAD' and (h['p_flags'] & 1):  # PF_X
            segs.append((h['p_vaddr'], elf.read(h['p_vaddr'], h['p_memsz'])))
    return segs


def find_gadgets(elf):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True

    found = {'popn': [], 'xor_self': [], 'write': [], 'inc_eax': [], 'int80': [], 'mov_reg': []}

    for base, data in _executable_segments(elf):
        for m in re.finditer(b'\xcd\x80', data):
            found['int80'].append(base + m.start())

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
                    if 'esp' not in regs:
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
                elif ins.mnemonic == 'inc' and ins.op_str == 'eax':
                    found['inc_eax'].append({'addr': base + start})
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
