"""Static polymorphism detection analysis for the M2 execve chain.
Builds 40 seeded variants (no exploit execution) and measures how detectable
they are two ways: a randomly placed fixed-length signature, and an adversarial
signature placed on the bytes that are invariant across every variant."""
import csv, random, struct
from execve_chain import build_execve_chain

BINARY, COMMAND, DATA_ADDR, N = '../targets/vuln3-32', '/bin//sh', 0x080da060, 40

variants = [build_execve_chain(BINARY, COMMAND, DATA_ADDR, rng=random.Random(s))
            for s in range(N)]
print(f'{len(set(variants))}/{N} byte-distinct variants')

def lcs_all(strings):
    s = min(strings, key=len); best = b''
    for i in range(len(s)):
        for j in range(len(s), i + len(best), -1):
            c = s[i:j]
            if len(c) > len(best) and all(c in t for t in strings):
                best = c; break
    return best

anchor = lcs_all(variants)
print(f'anchor (invariant across all {N}) = {len(anchor)} bytes, hex={anchor.hex()}')
print(f'a signature equal to the anchor matches {sum(anchor in v for v in variants)}/{N}')
for off in range(0, max(0, len(anchor) - 3)):
    print(f'  anchor[{off}:{off+4}] -> 0x{struct.unpack("<I", anchor[off:off+4])[0]:08x}')

ref, rng, R, rows = variants[0], random.Random(12345), 300, []
for L in range(4, 36, 4):
    acc = 0.0
    for _ in range(R):
        i = rng.randrange(0, len(ref) - L + 1)
        sig = ref[i:i+L]
        acc += sum(sig in v for v in variants) / N
    random_mean = acc / R
    anchor_cov = 1.0 if L <= len(anchor) else 0.0
    rows.append((L, round(random_mean, 4), anchor_cov))
    print(f'L={L:2d}  random-window mean detection={random_mean:.3f}  anchor={anchor_cov}')

with open('detection_curve.csv', 'w', newline='') as f:
    w = csv.writer(f); w.writerow(['L', 'random_mean_detection', 'anchor_detection']); w.writerows(rows)
print('wrote detection_curve.csv')
