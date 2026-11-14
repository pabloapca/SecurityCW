import os
import shutil
import tempfile
from pwn import *

def find_offset(binary_path, pattern_len=300, filename_arg='pattern_file'):
    binary_path = os.path.abspath(binary_path)
    context.arch = 'i386'

    original_cwd = os.getcwd()
    scratch_dir = tempfile.mkdtemp(dir=os.path.expanduser('~'))
    try:
        local_binary = os.path.join(scratch_dir, os.path.basename(binary_path))
        shutil.copy(binary_path, local_binary)
        os.chmod(local_binary, 0o755)

        pattern = cyclic(pattern_len)
        with open(os.path.join(scratch_dir, filename_arg), 'wb') as f:
            f.write(pattern)

        os.chdir(scratch_dir)
        p = process([local_binary, filename_arg])
        p.wait()

        core = p.corefile
        return cyclic_find(core.eip)
    finally:
        os.chdir(original_cwd)
        shutil.rmtree(scratch_dir, ignore_errors=True)

if __name__ == '__main__':
    import sys
    binary = sys.argv[1] if len(sys.argv) > 1 else './vuln3-32'
    print(f"offset to saved return address: {find_offset(binary)}")
