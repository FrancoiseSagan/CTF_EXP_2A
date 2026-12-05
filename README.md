# 实验 2A：Linux 栈溢出与 ROP 利用

本仓库包含实验 2A 的六个基础用例与一个中级 ROP 用例的利用脚本、题目二进制、运行时 libc 与运行结果。

## 题目

| 脚本 | 题目 | 技术 |
| --- | --- | --- |
| `exp/exp_ret2text.py` | bamboofox ret2text | 覆盖返回地址，跳转到程序内的 `system("/bin/sh")` |
| `exp/exp_ret2shellcode.py` | ret2shellcode-example | 栈上执行注入代码 |
| `exp/exp_ret2syscall.py` | bamboofox ret2syscall | 寄存器 gadget 与 `int 0x80` |
| `exp/exp_ret2libc1.py` | ret2libc1 | `system@plt` 与二进制内 `/bin/sh` |
| `exp/exp_ret2libc2.py` | ret2libc2 | `gets` 写入 `/bin/sh` 后再调用 `system` |
| `exp/exp_ret2libc3.py` | ret2libc3 | `puts` 泄漏 GOT，二次劫持 |
| `extra/exp_pwn100.py` | 2016-XDCTF-pwn100 | ret2csu 与 GOT 泄漏 |

前六个为 32 位 i386 题目，取自 ctf-wiki `ctf-challenges` 仓库；pwn100 为 64 位题目。

## 环境

- Linux x86-64，内核 6.14
- 32 位目标使用 i386 ELF，glibc 2.23-0ubuntu7（题目附带）
- pwn100 使用系统 glibc 2.39
- pwntools、gdb、ROPgadget、patchelf

## 准备

从 Ubuntu 16.04 的 `libc6-i386` 包中取得 `libc6-i386_2.23-0ubuntu7_amd64.deb`，然后：

```sh
python3 -m venv venv
. venv/bin/activate
pip install -r requirements.txt

mkdir -p sysroot provided run
dpkg-deb -x libc6-i386_2.23-0ubuntu7_amd64.deb sysroot
cp libc/libc.so.6 provided/libc.so.6

find bin -type f ! -name '*.c' -print0 | while IFS= read -r -d '' f; do
  n=$(basename "$f")
  cp "$f" "run/$n"
  patchelf --set-interpreter "$PWD/sysroot/lib32/ld-linux.so.2" \
    --set-rpath "$PWD/provided" "run/$n"
done
```

`run/` 中的副本只改解释器与 RPATH，代码与原始二进制一致。

## 运行

```sh
cd exp
../venv/bin/python exp_ret2text.py
../venv/bin/python exp_ret2shellcode.py
../venv/bin/python exp_ret2syscall.py
../venv/bin/python exp_ret2libc1.py
../venv/bin/python exp_ret2libc2.py
../venv/bin/python exp_ret2libc3.py
cd ../extra
../venv/bin/python exp_pwn100.py
```

每个脚本执行 `id` 并打印 `*_OK`。ret2libc3 与 pwn100 会先输出泄漏的 libc 地址，再进入第二阶段。

## 数据

`results/` 保存每个用例的运行输出，包括泄漏值、计算基址与命令执行结果。
