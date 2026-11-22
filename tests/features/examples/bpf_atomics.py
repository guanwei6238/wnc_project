"""Lists the atomic instructions in a BPF ELF: imm 0x0 is a plain add, 0x1 add with BPF_FETCH (returns the old value).

python3 -I bpf_atomics.py <prog.o>
"""
import struct
import sys

d = open(sys.argv[1], 'rb').read()
shoff, = struct.unpack_from('<Q', d, 0x28)
shentsize, shnum, shstrndx = struct.unpack_from('<HHH', d, 0x3a)
secs = [struct.unpack_from('<IIQQQQIIQQ', d, shoff + i * shentsize) for i in range(shnum)]
strtab = secs[shstrndx]


def name(off):
    return d[strtab[4] + off:d.index(b'\0', strtab[4] + off)].decode()


for s in secs:
    if s[1] == 1 and s[2] & 4:
        body = d[s[4]:s[4] + s[5]]
        for i in range(0, len(body), 8):
            op, regs, off, imm = struct.unpack_from('<BBhi', body, i)
            if op in (0xc3, 0xdb):
                width = 'u32' if op == 0xc3 else 'u64'
                print(f'{name(s[0])} insn {i // 8}: atomic {width} dst r{regs & 15} src r{regs >> 4} off {off} imm {imm:#x}')
