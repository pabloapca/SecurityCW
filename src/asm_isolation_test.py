"""
Minimal isolation test: does pwntools' asm() mis-encode a bare
"mov dword [reg], reg" with no explicit displacement?
"""
from pwn import asm, context, disasm

context.arch = 'i386'

variants = {
    'dword [edx]':    "mov dword [edx], eax",
    'dword [edx+0]':  "mov dword [edx+0], eax",
    'no dword kw':    "mov [edx], eax",
}

for label, line in variants.items():
    code = asm(f"""
    mov edx, 0x1000
    mov eax, 0x2000
    {line}
    """)
    print(f"--- {label} ---")
    print(code.hex())
    print(disasm(code))
    print()
