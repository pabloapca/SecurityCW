"""
Diagnostic: dump every instruction Capstone decodes from the M4 demo
shellcode, with raw bytes, so we can see exactly where the decode
goes wrong instead of guessing.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from pwn import context

from shellcode_demo import build_shellcode, DATA

context.arch = 'i386'
shellcode = build_shellcode(DATA)
print(f"{len(shellcode)} bytes total\n")

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
for ins in md.disasm(shellcode, 0x0):
    print(f"{ins.address:#04x}: {ins.bytes.hex():<16} {ins.mnemonic} {ins.op_str}")
