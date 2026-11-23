"""
M5 / x86-64: find a null-byte-free .data address to test
build_execve_chain against, same idea as M3's address-safety scan but
for 8-byte pointers instead of 4-byte ones.
"""
import struct
from pwn import ELF

BINARY = '../../targets/vuln3-64'


def main():
    elf = ELF(BINARY, checksec=False)
    sec = elf.get_section_by_name('.data')
    base, size = sec['sh_addr'], sec['sh_size']
    print(f".data = [0x{base:x}, 0x{base + size:x}), size={size}")

    found = []
    for addr in range(base, base + size - 0x200, 8):
        if b'\x00' not in struct.pack('<Q', addr):
            found.append(addr)

    print(f"{len(found)} null-byte-free 8-byte-aligned addresses "
          f"(out of {(size - 0x200) // 8})")
    for a in found[:10]:
        print(f"  0x{a:x}")


if __name__ == '__main__':
    main()
