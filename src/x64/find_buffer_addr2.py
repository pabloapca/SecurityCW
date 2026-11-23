import os
import shutil
import tempfile
from pwn import context, process

context.arch = 'amd64'

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
BINARY = os.path.abspath(os.path.join(SCRIPT_DIR, '..', '..', 'targets', 'vuln3-64'))
MARKER = b'M' * 8
FILENAME = 'pivot_payload'   # must exactly match the filename pivot_exploit.py writes to


def run_once():
    original_cwd = os.getcwd()
    scratch_dir = tempfile.mkdtemp(dir=os.path.expanduser('~'))
    try:
        os.chdir(scratch_dir)
        payload = MARKER
        payload += b'A' * (32 - len(payload))
        payload += b'C' * 8
        payload += b'D' * 8
        payload += b'A' * (300 - len(payload))
        with open(FILENAME, 'wb') as f:
            f.write(payload)
        p = process([BINARY, FILENAME])
        p.wait()
        core = p.corefile
        return list(core.search(MARKER))
    finally:
        os.chdir(original_cwd)
        shutil.rmtree(scratch_dir, ignore_errors=True)


def main():
    print(f"using binary: {BINARY}, filename: {FILENAME}")
    hits1 = run_once()
    hits2 = run_once()
    print(f"run 1: marker found at {[hex(a) for a in hits1]}")
    print(f"run 2: marker found at {[hex(a) for a in hits2]}")
    if hits1 and hits2 and hits1 == hits2:
        print("DETERMINISTIC for this filename")


if __name__ == '__main__':
    main()
