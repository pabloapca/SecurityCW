"""Static M4 byte-independence check: does the ROP chain contain the
shellcode's own executable bytes? (ROPInjector's core claim.)"""
import random
from shellcode_to_rop import shellcode_to_rop
from shellcode_demo import build_shellcode, DATA
from exit_demo import build_exit_shellcode, EXIT_CODE_WORD

BINARY = '../targets/vuln3-32'

def longest_reused_run(a, b):
    best = 0
    for i in range(len(a)):
        for j in range(i + best + 1, len(a) + 1):
            if a[i:j] in b: best = j - i
            else: break
    return best

for name, sc in [('execve', build_shellcode(DATA)),
                 ('exit(42)', build_exit_shellcode(EXIT_CODE_WORD))]:
    chain = shellcode_to_rop(BINARY, sc, rng=random.Random(0))
    run = longest_reused_run(sc, chain)
    has_int80 = b'\xcd\x80' in chain
    print(f'{name:8s}: shellcode={len(sc):3d}B  chain={len(chain):3d}B  '
          f'longest_reused_run={run}B  cd80_in_chain={has_int80}  '
          f'expansion={len(chain)/len(sc):.2f}x')
