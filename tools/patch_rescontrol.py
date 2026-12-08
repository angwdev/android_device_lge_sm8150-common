#!/usr/bin/env python3
"""Patch vendor.lge.hardware.powerhint.rescontrol@2.0-common.so (LG G8X) so its
static constructor (at 0xc134) runs inside a trampoline that saves/restores ALL
callee-saved registers x19-x28. The vendor constructor path clobbers callee-saved
registers on the missing-per_app_desc.xml path; Android 17's linker keeps live state
in more registers than the x24/x25 the 23.2 fixup preserved, so it crashes again.

The trampoline lives in the zero padding after the R+X LOAD segment (file 0x14a40),
and that segment's FileSiz/MemSiz are extended to 0xa000 (ends at 0x15000, the
start of the next LOAD), so no layout changes.
Usage: patch_rescontrol.py in.so out.so
"""
import struct, subprocess, sys

src, dst = sys.argv[1], sys.argv[2]
d = bytearray(open(src, 'rb').read())

WRAP = 0xc134          # init_array target (static ctor)
CAVE = 0x14a40         # file offset == vaddr in this lib
PLT_CTOR = 0x14240     # AppPowerHintInfo::AppPowerHintInfo(int)@plt
PLT_ATEXIT = 0x14250   # __cxa_atexit@plt
DTOR = 0xbb88          # destructor passed to __cxa_atexit (from original adr x0)
DSO = 0x15000          # __dso_handle (original adr x2)
OBJ_GOT_PAGE, OBJ_GOT_OFF = 0x15000, 0x528   # adrp x19, 0x15000; ldr x19,[x19,#0x528]

def asm(lines):
    out = b''
    for pc, ins in lines:
        r = subprocess.run(['llvm-mc', '-triple=aarch64', '-show-encoding'],
                           input=ins + '\n', capture_output=True, text=True, check=True)
        enc = r.stdout.split('encoding: [')[1].split(']')[0]
        out += bytes(int(b, 16) for b in enc.split(','))
    return out

def rel(pc, target):
    return f'#{target - pc}'

prog = []
pc = CAVE
def emit(fmt):
    global pc
    prog.append((pc, fmt(pc)))
    pc += 4

emit(lambda p: 'stp x29, x30, [sp, #-0x60]!')
emit(lambda p: 'mov x29, sp')
emit(lambda p: 'stp x19, x20, [sp, #0x10]')
emit(lambda p: 'stp x21, x22, [sp, #0x20]')
emit(lambda p: 'stp x23, x24, [sp, #0x30]')
emit(lambda p: 'stp x25, x26, [sp, #0x40]')
emit(lambda p: 'stp x27, x28, [sp, #0x50]')
emit(lambda p: f'adrp x19, #{OBJ_GOT_PAGE - (p & ~0xfff)}')
emit(lambda p: f'ldr x19, [x19, #{OBJ_GOT_OFF}]')
emit(lambda p: 'mov w1, #10')
emit(lambda p: 'mov x0, x19')
emit(lambda p: f'bl {rel(p, PLT_CTOR)}')
emit(lambda p: 'mov x1, x19')
emit(lambda p: f'adr x0, {rel(p, DTOR)}')
emit(lambda p: f'adr x2, {rel(p, DSO)}')
emit(lambda p: f'bl {rel(p, PLT_ATEXIT)}')
emit(lambda p: 'ldp x19, x20, [sp, #0x10]')
emit(lambda p: 'ldp x21, x22, [sp, #0x20]')
emit(lambda p: 'ldp x23, x24, [sp, #0x30]')
emit(lambda p: 'ldp x25, x26, [sp, #0x40]')
emit(lambda p: 'ldp x27, x28, [sp, #0x50]')
emit(lambda p: 'ldp x29, x30, [sp], #0x60')
emit(lambda p: 'ret')

code = asm(prog)
assert all(b == 0 for b in d[CAVE:CAVE + len(code)]), 'cave not empty'
d[CAVE:CAVE + len(code)] = code
# wrapper -> tail branch into trampoline
d[WRAP:WRAP + 4] = asm([(WRAP, f'b {rel(WRAP, CAVE)}')])

# extend the R+X PT_LOAD
e_phoff = struct.unpack_from('<Q', d, 0x20)[0]
e_phentsize, e_phnum = struct.unpack_from('<HH', d, 0x36)
for i in range(e_phnum):
    o = e_phoff + i * e_phentsize
    p_type, p_flags, p_off, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from('<IIQQQQQQ', d, o)
    if p_type == 1 and p_flags == 5 and p_off == 0xb000:
        assert p_off + p_filesz <= CAVE and CAVE + len(code) <= 0x15000
        struct.pack_into('<QQ', d, o + 32, 0xa000, 0xa000)
        break
else:
    raise SystemExit('RX LOAD not found')
open(dst, 'wb').write(d)
print('patched', len(code), 'bytes of trampoline')
