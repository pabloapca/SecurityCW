"""
Validate offset_finder.py's find_offset() against binaries other than
vuln3-32: Lab 3's own stack.c (different input convention -- no argv at
all, hardcoded "badfile" in cwd) and two new targets with stack layouts
vuln3-32 doesn't exercise (a nested function call with a non-buffer local
ahead of the vulnerable buffer, and two buffers where the vulnerable one
isn't the first local declared).

Does not modify offset_finder.py. stack.c needs the filename_arg
parameter find_offset() already exposes, since it ignores argv and
always opens a literal "badfile" in its cwd rather than whatever file
it's actually handed.
"""
import os

from offset_finder import find_offset

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
TARGETS_DIR = os.path.abspath(os.path.join(SCRIPT_DIR, '..', 'targets'))
TEST_DIR = os.path.join(TARGETS_DIR, 'offset_finder_tests')

VULN3_32 = os.path.join(TARGETS_DIR, 'vuln3-32')
STACK = os.path.join(TEST_DIR, 'stack')
VULN_NESTED = os.path.join(TEST_DIR, 'vuln_nested')
VULN_DOUBLEBUF = os.path.join(TEST_DIR, 'vuln_doublebuf')


def try_offset(label, binary_path, **kwargs):
    try:
        offset = find_offset(binary_path, **kwargs)
    except Exception as e:
        print(f"{label}: exception during find_offset: {e!r}")
        return
    if offset == -1:
        print(f"{label}: cyclic pattern NOT found in EIP "
              f"(crash wasn't caused by the controlled overflow)")
    else:
        print(f"{label}: offset = {offset}")


def main():
    print("=== Control: vuln3-32 (known answer: 44) ===")
    try_offset("vuln3-32", VULN3_32)

    print("\n=== New target: vuln_nested (nested call, int local before buffer) ===")
    try_offset("vuln_nested", VULN_NESTED)

    print("\n=== New target: vuln_doublebuf (two buffers, vulnerable one is second) ===")
    try_offset("vuln_doublebuf", VULN_DOUBLEBUF)

    print("\n=== Lab 3's stack.c, called the naive way (default filename_arg) ===")
    print("stack.c ignores argv and always opens a literal \"badfile\" in its "
          "cwd, so the default filename_arg='pattern_file' means it never "
          "actually reads the pattern:")
    try_offset("stack (naive)", STACK)

    print("\n=== Lab 3's stack.c, with filename_arg='badfile' ===")
    try_offset("stack (filename_arg='badfile')", STACK, filename_arg='badfile')


if __name__ == '__main__':
    main()
