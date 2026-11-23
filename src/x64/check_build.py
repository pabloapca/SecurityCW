"""
M5 step 0: confirm vuln3.c compiles natively as a 64-bit ELF on this same
VM -- no new box, no new Vagrantfile, just the native (non -m32) gcc
already present -- and that pwntools/Capstone can inspect it as amd64
before any gadget-finding logic is touched.
"""
import os
import subprocess

from pwn import context, ELF

TARGETS_DIR = os.path.abspath('../../targets')
SRC = os.path.join(TARGETS_DIR, 'vuln3.c')
BIN64 = os.path.join(TARGETS_DIR, 'vuln3-64')


def main():
    subprocess.run(
        ['gcc', '-fno-stack-protector', '-static', SRC, '-o', BIN64],
        check=True, cwd=TARGETS_DIR,
    )
    print(f"built {BIN64}")

    out = subprocess.run(
        ['file', BIN64],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        universal_newlines=True, check=True,
    )
    print(out.stdout.strip())

    context.arch = 'amd64'
    elf = ELF(BIN64, checksec=False)
    print(f"ELF class: {elf.elfclass}-bit, arch: {elf.arch}, entry: {hex(elf.entry)}")


if __name__ == '__main__':
    main()
