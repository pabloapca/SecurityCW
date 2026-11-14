from pwn import *

context.arch = 'i386'

pattern = cyclic(300)
with open('pattern_file', 'wb') as f:
    f.write(pattern)

p = process(['./vuln3-32', 'pattern_file'])
p.wait()

core = p.corefile
offset = cyclic_find(core.eip)
print(f"offset to saved return address: {offset}")
