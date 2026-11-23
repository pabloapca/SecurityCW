import os
import shutil
import sys
import tempfile

from pwn import context, process

context.arch = 'amd64'

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
BINARY = os.path.abspath(os.path.join(SCRIPT_DIR, '..', '..', 'targets', 'vuln3-64'))

sys.path.insert(0, SCRIPT_DIR)
from pivot_exploit import build_payload, BUFFER_ADDR


def main():
    original_cwd = os.getcwd()
    scratch_dir = tempfile.mkdtemp(dir=os.path.expanduser('~'))
    try:
        os.chdir(scratch_dir)
        payload = build_payload()
        with open('pivot_dump', 'wb') as f:
            f.write(payload)
        print(f"payload length: {len(payload)}")

        p = process([BINARY, 'pivot_dump'])
        p.wait()
        core = p.corefile

        mem = core.read(BUFFER_ADDR, len(payload))

        print(f"{'offset':>6}  {'file':>18}  {'memory':>18}  match?")
        diffs = 0
        for i in range(0, len(payload), 8):
            file_chunk = payload[i:i + 8]
            mem_chunk = mem[i:i + 8]
            match = "SAME" if file_chunk == mem_chunk else "DIFF"
            if match == "DIFF":
                diffs += 1
            print(f"{i:6d}  {file_chunk.hex():>18}  {mem_chunk.hex():>18}  {match}")
        print(f"total differing 8-byte words: {diffs}")
    finally:
        os.chdir(original_cwd)
        shutil.rmtree(scratch_dir, ignore_errors=True)


if __name__ == '__main__':
    main()
