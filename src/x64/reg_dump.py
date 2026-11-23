"""
Diagnostic: dump every general-purpose register from the x86-64 crash to
see which one holds bytes from the cyclic pattern. RIP is a legitimate
code address here, not pattern bytes, so the crash isn't at `ret` -- some
other saved value is getting corrupted and dereferenced first. Whichever
register holds pattern-looking bytes tells us which local variable that
is, before we assume anything about the offset.
"""
import os
import shutil
import tempfile

from pwn import context, process, cyclic

context.arch = 'amd64'

BINARY = os.path.abspath('../../targets/vuln3-64')


def main():
    original_cwd = os.getcwd()
    scratch_dir = tempfile.mkdtemp(dir=os.path.expanduser('~'))
    try:
        os.chdir(scratch_dir)
        pattern = cyclic(300, n=8)
        with open('pattern_file', 'wb') as f:
            f.write(pattern)

        p = process([BINARY, 'pattern_file'])
        p.wait()
        core = p.corefile

        regs = ['rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rbp', 'rsp', 'rip',
                'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15']
        for r in regs:
            v = getattr(core, r)
            print(f"{r:>4} = 0x{v:016x}")
    finally:
        os.chdir(original_cwd)
        shutil.rmtree(scratch_dir, ignore_errors=True)


if __name__ == '__main__':
    main()
