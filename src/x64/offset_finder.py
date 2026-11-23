"""
M5 / x86-64: find_offset, adapted from the 32-bit version.

Same technique as src/offset_finder.py (cyclic pattern -> crash -> read
a corrupted value out of the corefile -> cyclic_find), but this binary's
64-bit epilogue (`leave; ret`) crashes before ever reaching `ret`: `leave`
does `mov rsp, rbp` then pops the saved RBP off whatever RSP now points
to -- since our overflow already corrupted the saved RBP with pattern
bytes, that pop dereferences garbage and faults right there, with RIP
still pointing at a legitimate code address inside the function. The
actual overwritten return address, one slot further up the stack, never
gets used.

Standard x86-64 prologue (`push rbp; mov rbp, rsp`) puts the saved RBP
exactly 8 bytes below the saved return address on the stack, so: find
where the pattern landed in RBP, add 8, and that's the offset to the
return address itself. Falls back to reading RIP directly (the 32-bit
binary's behaviour) in case a given binary's crash does land cleanly on
`ret` with a corrupted RIP.
"""
import os
import shutil
import tempfile

from pwn import context, process, cyclic, cyclic_find

context.arch = 'amd64'


def find_offset(binary_path, pattern_len=300, filename_arg='pattern_file'):
    binary_path = os.path.abspath(binary_path)
    original_cwd = os.getcwd()
    scratch_dir = tempfile.mkdtemp(dir=os.path.expanduser('~'))
    try:
        os.chdir(scratch_dir)

        pattern = cyclic(pattern_len, n=8)
        with open(filename_arg, 'wb') as f:
            f.write(pattern)

        p = process([binary_path, filename_arg])
        p.wait()
        core = p.corefile

        rip_offset = cyclic_find(core.rip, n=8)
        if rip_offset != -1:
            return rip_offset

        rbp_offset = cyclic_find(core.rbp, n=8)
        if rbp_offset != -1:
            return rbp_offset + 8

        raise ValueError(
            f"pattern not found in RIP (0x{core.rip:016x}) or "
            f"RBP (0x{core.rbp:016x}) -- crash may be corrupting a "
            f"different saved value; inspect the corefile manually"
        )
    finally:
        os.chdir(original_cwd)
        shutil.rmtree(scratch_dir, ignore_errors=True)


if __name__ == '__main__':
    import sys
    binary = sys.argv[1] if len(sys.argv) > 1 else '../../targets/vuln3-64'
    print(f"offset = {find_offset(binary)}")
