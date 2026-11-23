import os
import shutil
import tempfile

from pwn import context, process

context.arch = 'amd64'

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
BINARY = os.path.abspath(os.path.join(SCRIPT_DIR, '..', '..', 'targets', 'vuln3-64'))
FILENAME = 'pivot_payload'
PAYLOAD_LEN = 240


def build_marker_payload():
    payload = bytearray()
    for i in range(0, PAYLOAD_LEN, 8):
        marker = f"O{i:07d}".encode()  # e.g. offset 128 -> b'O0000128'
        payload += marker
    return bytes(payload[:PAYLOAD_LEN])


def main():
    original_cwd = os.getcwd()
    scratch_dir = tempfile.mkdtemp(dir=os.path.expanduser('~'))
    try:
        os.chdir(scratch_dir)
        payload = build_marker_payload()
        with open(FILENAME, 'wb') as f:
            f.write(payload)
        print(f"payload length: {len(payload)}")

        p = process([BINARY, FILENAME])
        p.wait()
        core = p.corefile

        for i in range(0, PAYLOAD_LEN, 8):
            marker = f"O{i:07d}".encode()
            hits = list(core.search(marker))
            print(f"file offset {i:3d} ({marker.decode()}): found at {[hex(a) for a in hits]}")
    finally:
        os.chdir(original_cwd)
        shutil.rmtree(scratch_dir, ignore_errors=True)


if __name__ == '__main__':
    main()
