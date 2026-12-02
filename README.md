# Automatic ROP Exploit Generation (COMSM0049)

A toolchain that automates return-oriented-programming exploitation. It finds the
overflow offset automatically, builds null-byte-free `execve` ROP chains for an
arbitrary command and `.data` address, translates arbitrary shellcode into an
equivalent ROP chain, ports the attack to x86-64 via a stack pivot, and generates
polymorphic (byte-distinct, functionally identical) variants.

This README lets you run the tool and reproduce every result presented in the
report. Follow it top to bottom: one-time setup, the per-session settings, how to
run the exploit directly, then the reproduction commands.

---

## 1. Repository layout

```
targets/
  vuln3.c                      source for the vulnerable target
  build.sh                     builds vuln3-32 and vuln3-64
  vuln3-32, vuln3-64           built binaries (gitignored, rebuilt on demand)
  offset_finder_tests/         extra targets for the generality test
    stack.c                    Lab 3's own vulnerable program
    vuln_nested.c              nested-call layout (also built -static as vuln_nested_static for the full-pipeline test)
    vuln_doublebuf.c           two-buffer layout
src/
  offset_finder.py             automatic offset discovery: find_offset(binary)
  gadgets.py                   gadget finder (Capstone, backward scan from each ret)
  execve_chain.py              execve chain builder: build_execve_chain(binary, command, data_addr, rng, trace)
  shellcode_to_rop.py          shellcode translator: shellcode_to_rop(binary, shellcode, rng, trace)
  shellcode_demo.py            builds the execve test shellcode
  exit_demo.py                 builds the exit(42) test shellcode
  robustness_test.py           .data address-safety scan + functional sample
  polymorphism_test.py         40 seeded execve-chain variants
  shellcode_polymorphism_test.py  40 variants of the execve shellcode chain
  exit_polymorphism_test.py    40 variants of the exit(42) shellcode chain
  polymorphism_eval.py         deeper polymorphism metrics (sliding-window, per-role, length)
  eval_detection.py            detection-resistance curve + invariant anchor (writes detection_curve.csv)
  eval_byte_independence.py    byte-independence table (shared run, cd80, expansion)
  gadget_survey.py             encoder feasibility phase 1 (neg/add/sub/xor survey)
  gadget_survey_memload.py     encoder feasibility phase 2 (mov reg,[reg2] survey)
  offset_finder_test.py        offset-finder generality (vuln3-32, nested, doublebuf, stack.c)
  generalization_test.py       full-pipeline test on vuln_nested_static
  x64/
    execve_chain.py            x64 chain builder (polymorphism-enabled)
    gadgets.py                 x64 gadget finder
    pivot_exploit.py           working x86-64 exploit (stack pivot)
    polymorphism_test.py       x64 gadget-selection diversity + the structural blocker
```

---

## 2. Environment

All work runs inside a Vagrant-provisioned virtual machine. The `Vagrantfile`
ships in this repo, so no manual VM configuration is needed: `vagrant up` brings up
an Ubuntu 18.04 (`ubuntu/bionic64`) guest and mounts this repo inside it at
`/vagrant`. The box is a renamed copy of the Lab 4 environment.

The targets are built without stack canaries (`-fno-stack-protector`) and are
statically linked and non-PIE, and ASLR is disabled inside the VM (section 4), so
addresses are fixed. The non-executable stack (NX) is left on, which is what makes
return-oriented programming necessary rather than classic shellcode injection.

### Prerequisites (host machine)

- VirtualBox
- Vagrant

Everything else is installed inside the VM by the setup below.

---

## 3. Setup

Bring up and enter the VM. The repo is mounted inside it at `/vagrant`.

```bash
# From the repo root on the host:
vagrant up
vagrant ssh
```

Install dependencies (inside the VM). The version pins are required for the box's
Python 3.6.

```bash
sudo apt update
sudo apt install -y gcc-multilib gdb python3-pip build-essential libffi-dev python3-dev

pip3 install --upgrade pip setuptools wheel
pip3 install capstone "pwntools<4.10" "pyelftools<0.29"
```

Build the targets:

```bash
cd /vagrant/targets
bash build.sh          # produces vuln3-32 and vuln3-64

# Extra targets used by the generality tests
cd offset_finder_tests
gcc -g -m32 -fno-stack-protector -z execstack stack.c         -o stack
gcc -g -m32 -fno-stack-protector -z execstack vuln_nested.c    -o vuln_nested
gcc -g -m32 -fno-stack-protector -z execstack vuln_doublebuf.c -o vuln_doublebuf
gcc -g -m32 -static -fno-stack-protector -z execstack vuln_nested.c -o vuln_nested_static
```

---

## 4. Per-session settings

These three settings reset on every reboot and every new shell. Set them once per
session before running anything that reads a core dump. Skipping them is the most
common cause of a run failing with an empty or missing core file.

```bash
sudo sysctl -w kernel.randomize_va_space=0             # disable ASLR
echo "core" | sudo tee /proc/sys/kernel/core_pattern   # plain core files, not apport
ulimit -c unlimited                                    # allow core dumps in this shell
```

Run every command below from `/vagrant/src`:

```bash
cd /vagrant/src
```

---

## 5. Using the tool directly

Beyond reproducing the results below, the core deliverable, the parameterised
`execve` chain builder, can be run on its own against any command and any
null-byte-free `.data` address. From `src/`:

```bash
python3 execve_chain.py <binary> "<command>" <data_addr_hex> [seed]
```

For example:

```bash
python3 execve_chain.py ../targets/vuln3-32 "/bin//sh" 0x080da060
```

This finds the offset, builds a null-free ROP chain for the given command, and
writes the finished payload to `./exploit_payload`. Feed that file to the target to
trigger the exploit and get a shell:

```bash
../targets/vuln3-32 exploit_payload
```

The command and address are arbitrary: pass a different command (for example
`"/bin//sh -c id"`) or a different `.data` address and the chain is rebuilt for it.
The optional fourth argument is a seed for a reproducible polymorphic variant; omit
it for fresh randomness each run. The offset-finding step inside the builder reads a
core dump, so run it from a local-disk directory rather than the `/vagrant` share.

---

## 6. Reproducing the report

Each step names the result it reproduces and the value to expect. All
exploit-running scripts copy the target into a local-disk scratch directory first,
so nothing is written to the shared folder.

### Automatic offset discovery (Design and Implementation) -> offset = 44

```bash
python3 offset_finder.py ../targets/vuln3-32
```
Expect: `offset to saved return address: 44` (matches Lab 4's manual value).

### Offset-finder generality (Evaluation, Generalisation) -> 44 / 32 / 96, stack = 36

```bash
python3 offset_finder_test.py
```
Expect: `vuln3-32` = 44, `vuln_nested` = 32, `vuln_doublebuf` = 96. For Lab 3's
`stack.c` the naive call reports no match (it ignores `argv` and opens a hardcoded
`badfile`), and the call with `filename_arg='badfile'` recovers offset = 36.

### execve chain robustness across many addresses (Evaluation) -> 98.5%, 18/20, 5/5

```bash
python3 robustness_test.py
```
Expect: 904 four-byte `.data` windows scanned, 890 null-free (98.5%); 18 of 20
sampled addresses spawn a shell, the other 2 cleanly rejected with `ChainError` on
a derived-address null byte; all 5 test commands run. This run executes ~25
exploits, so allow up to a couple of minutes.

### Shellcode-to-ROP byte independence (Evaluation, Table) -> shared run 4B, no cd80

```bash
python3 eval_byte_independence.py
```
Expect the table's two rows: `execve` 84B -> 168B, shared run 4B, `cd80` absent,
2.0x; `exit(42)` 10B -> 28B, shared run 4B, `cd80` absent, 2.8x.

### Shellcode-to-ROP functional correctness (Design and Implementation) -> 40/40 each

```bash
python3 shellcode_polymorphism_test.py   # execve shellcode:  40/40 distinct, 40/40 functional
python3 exit_polymorphism_test.py        # exit(42) shellcode: 40/40 distinct, 40/40 functional
```
These also give the polymorphism shellcode results (signature reappearance 18/40
and 1/40 respectively). Each runs 40 exploits.

### General-encoder feasibility, the negative result (Design and Implementation) -> not achievable

```bash
python3 gadget_survey.py          # neg/add/sub target only eax; no eax->ebx/ecx/edx transfer
python3 gadget_survey_memload.py  # only mov eax,[eax] and mov edi,[edx]; none target ebx/ecx/edx
```
Both confirm no gadget path sets `ebx`/`ecx`/`edx` from a null-free value, which is
why the `ebx = 0x2a2a2a2a` workaround for `exit(42)` stays. Static analysis only,
nothing is executed.

### x86-64 port (Design and Implementation) -> working shell

```bash
python3 x64/pivot_exploit.py
```
Expect a spawned shell reporting `uid=1000(vagrant) gid=1000(vagrant) ...` and exit
status 0, achieved by pivoting the stack into `main`'s `fread` buffer.

### Polymorphism, 32-bit (Evaluation) -> 40/40 distinct and functional

```bash
python3 polymorphism_test.py       # execve chain: 40/40 distinct, 40/40 functional, signature reappearance 1/40
```
(The two shellcode harnesses above are the shellcode half of this result.)

### Polymorphism, x64 negative result (Evaluation) -> diversity real, no variant runs

```bash
python3 x64/polymorphism_test.py
```
Expect 40/40 distinct gadget-selection traces but exactly one `ChainError` reason
across all 40 seeds: the structural null-byte blocker fires identically regardless
of gadget choice. This is the reported negative result, not a failure.

### Deeper polymorphism metrics (Evaluation support) -> per-target table

```bash
python3 polymorphism_eval.py
```
Expect, per target: sliding-window reappearance stats, distinct gadgets per role,
and chain-length mean/stdev. The execve-chain L=8 figure corroborates the 0.224
detection figure below.

### Detection resistance and the invariant anchor (Evaluation, Figure) -> 35.8% -> 2.6%, anchor 21B

```bash
python3 eval_detection.py
cat detection_curve.csv
```
Expect: 40/40 byte-distinct variants; a 21-byte invariant anchor whose windows
decode to the `.data` pointer destinations `0x080da060` / `06c` / `070`; random
signature mean detection falling from 35.8% at L=4 to 2.6% at L=32, with the anchor
matching 40/40 up to L=20. The `detection_curve.csv` it writes is the data behind
the detection figure.

### Full-pipeline generalization (Evaluation, Generalisation) -> 3x success

```bash
python3 generalization_test.py
```
Expect all three chain types (execve chain, execve shellcode, exit shellcode) to
build AND run successfully against `vuln_nested_static`, a second static binary of
different source structure, with no change to the gadget-finding or chain-building
code.

---

## 7. Expected-output quick reference

| Result | Command | Expected |
|---|---|---|
| Build an exploit (any command/address) | `execve_chain.py <binary> "<cmd>" <addr>` | writes `exploit_payload` |
| Offset discovery | `offset_finder.py ../targets/vuln3-32` | 44 |
| Offset generality | `offset_finder_test.py` | 44 / 32 / 96 / stack 36 |
| Address safety | `robustness_test.py` | 98.5%, 18/20, 5/5 |
| Byte independence | `eval_byte_independence.py` | shared run 4B, no cd80 |
| Shellcode functional | `shellcode_polymorphism_test.py`, `exit_polymorphism_test.py` | 40/40 each |
| Encoder feasibility | `gadget_survey.py`, `gadget_survey_memload.py` | not achievable |
| x64 shell | `x64/pivot_exploit.py` | uid=1000, exit 0 |
| Polymorphism 32-bit | `polymorphism_test.py` | 40/40, reappearance 1/40 |
| Polymorphism x64 negative | `x64/polymorphism_test.py` | 40/40 distinct, 1 error reason |
| Detection curve | `eval_detection.py` | 35.8% -> 2.6%, anchor 21B |
| Full-pipeline generality | `generalization_test.py` | 3x success |

---

## 8. Troubleshooting

- Empty or missing core file: re-run the three commands in section 4. They reset on
  every reboot and every new shell.
- Do not run the exploit scripts from `/vagrant` directly. The shared folder
  (`vboxsf`) does not reliably accept core-dump writes. The scripts already copy the
  target into a local scratch directory under `$HOME`; keep it that way.
- `No module named 'pwn'` or an `elftools.common.py3compat` import error: the Python
  packages were not installed or not pinned. Re-run the `pip3 install` line in
  section 3 exactly, with the version pins.
- A chain builds but no shell appears: confirm ASLR is off
  (`cat /proc/sys/kernel/randomize_va_space` should print `0`).
```
