<div align="center">

# 🔐 CLASSIC PASSWD: STATIC REVERSE ENGINEERING

**`> "I FORGOT MY PASSWORD, CAN YOU GIVE ME ACCESS?" A STACK STRING AND A DECOY LOOP.`**

![type](https://img.shields.io/badge/type-reverse%20engineering-d62828?style=for-the-badge&labelColor=000000)
![binary](https://img.shields.io/badge/binary-ELF%20x86--64%20PIE-d62828?style=for-the-badge&labelColor=000000)
![method](https://img.shields.io/badge/method-static%20analysis-d62828?style=for-the-badge&labelColor=000000)
![flag](https://img.shields.io/badge/flag-solved-d62828?style=for-the-badge&labelColor=000000)

</div>

---

## `$ whoami`

Write-up of a small reverse engineering lab. A not-stripped, PIE x86-64 ELF binary asks for a username, and the task is "I forgot my password, can you give me access to the program?" and get the flag.

No debugger or execution was needed to find the logic: everything was recovered with a static disassembly, and only verified afterwards by running the binary once with the recovered input.

## `$ cat findings.txt`

| Item | Detail |
|------|--------|
| Binary | `challenge.elf`, ELF 64-bit LSB PIE, x86-64, dynamically linked, **not stripped** |
| Structure | `main()` calls `vuln()` (login check), then `gfl()` ("Get FLag") |
| Username | `AGB6js5d9dkG7`, hidden as a **stack string** built from `mov` immediates |
| Flag logic | Nested decoy loop that prints only for `i = 0x638a78` and `j = 0x2130` |
| Flag | `[REDACTED]` (the two numbers printed back to back) |

## 📑 Table of contents

- [🔎 1. Recon](#-1-recon)
- [🧵 2. vuln(): the login check](#-2-vuln-the-login-check)
- [🏁 3. gfl(): Get FLag](#-3-gfl-get-flag)
- [✅ 4. Verification](#-4-verification)
- [🧾 Indicators](#-indicators)
- [🧭 MITRE ATT&CK mapping](#-mitre-attck-mapping)
- [💡 Lessons learned](#-lessons-learned)
- [🧰 Tools used](#-tools-used)

---

## 🔎 1. Recon

```bash
file challenge.elf
challenge.elf: ELF 64-bit LSB pie executable, x86-64, dynamically linked, not stripped
```

Not stripped, so function names survive. Disassembling with `objdump -d -M intel` shows `main()` is trivial: it only calls two functions in order, `vuln()` and then `gfl()`.

```bash
objdump -d -M intel challenge.elf
```

```
12f6:  call  1185 <vuln>
1304:  call  1289 <gfl>
```

![Overview](images/01-overview.png)

## 🧵 2. vuln(): the login check

`vuln()` reads a username with `scanf("%s", ...)`, copies it with `strcpy()` into a stack buffer, and compares it against a secret string with `strcmp()`. The function name hints at the unsafe copy, but exploiting the overflow is not needed here.

The secret string is never a contiguous blob in `.rodata`: a plain `strings` dump never shows it. It is built on the stack piece by piece with `mov` and `movabs` using raw immediate values, a classic **stack string**:

```
movabs rax, 0x6435736a36424741       ; little-endian bytes -> "AGB6js5d"
mov    [rbp-0x23e], rax
mov    DWORD [rbp-0x236], 0x476b6439 ; little-endian bytes -> "9dkG"
mov    WORD  [rbp-0x232], 0x37       ; little-endian bytes -> "7\0"
```

Each immediate is stored little-endian, so the bytes are read from the lowest to the highest:

```
0x6435736a36424741 -> 41 47 42 36 6a 73 35 64 -> A G B 6 j s 5 d
0x476b6439         -> 39 64 6b 47             -> 9 d k G
0x37               -> 37 00                   -> 7 NUL
```

The three pieces sit at consecutive addresses (`-0x23e`, `-0x236`, `-0x232`), so concatenated in memory order the username is **`AGB6js5d9dkG7`**. The same decode can be done in one line:

```bash
python3 -c "import struct; print((struct.pack('<Q',0x6435736a36424741)+struct.pack('<I',0x476b6439)+b'7').decode())"
```

If the comparison succeeds, the program prints `Welcome` and returns into `main()`. Otherwise it prints `Authentication Error` and calls `exit(0)`.

![vuln stack string](images/02-vuln-stackstring.png)

## 🏁 3. gfl(): Get FLag

After `vuln()` returns, `main()` calls `gfl()`: a nested loop over two large ranges.

```c
for (i = 0x52c8d5; i <= 0x77d088; i++) {
    if (i != 0x638a78) continue;       // only this i matters
    for (j = 0x1474; j <= 0x270e; j++) {
        if (j == 0x2130) {             // only this j matters
            printf("<flag-prefix>{%d%d}", i, j);
            exit(0);
        }
    }
}
```

Both loops run across huge ranges, but `printf` and `exit` fire only for one exact `(i, j)` pair. Every other iteration is a decoy that burns CPU time, an attempt to discourage naive brute forcing or dynamic tracing.

Reading the two comparison immediates directly off the disassembly:

| Value | Hex | Decimal |
|-------|-----|---------|
| `i` | `0x638a78` | 6523512 |
| `j` | `0x2130` | 8496 |

The format string at `0x203d` is `"<prefix>{%d%d}"`, so the two decimals are printed back to back with no separator. The flag is `[REDACTED]`.

![gfl flag loop](images/03-gfl-flag-loop.png)

## ✅ 4. Verification

Running the binary once with the recovered username confirms the whole chain:

```bash
echo "AGB6js5d9dkG7" | ./challenge.elf
Insert your username:
Welcome
[flag printed]
```

![verify run](images/04-verify-run.png)

> The terminal screenshots are renderings of the analysis output.

---

## 🧾 Indicators

| Type | Value |
|------|-------|
| Binary | `challenge.elf`, x86-64 PIE, not stripped |
| Functions | `main`, `vuln` (`0x1185`), `gfl` (`0x1289`) |
| Secret username | `AGB6js5d9dkG7` (stack string at `rbp-0x23e`) |
| Decoy loop bounds | `i` from `0x52c8d5` to `0x77d088`, `j` from `0x1474` to `0x270e` |
| Real pair | `i = 0x638a78`, `j = 0x2130` |
| Weakness | `scanf("%s")` plus `strcpy` into a stack buffer (unused overflow) |

## 🧭 MITRE ATT&CK mapping

The techniques below are the ones this binary imitates. Real malware uses the same tricks.

| Technique | ID | Where |
|-----------|----|-------|
| Obfuscated Files or Information: Stack Strings | T1027.019 | Username built from `mov` immediates |
| Obfuscated Files or Information | T1027 | Decoy loop hiding the real branch |
| Deobfuscate/Decode Files or Information | T1140 | Reassembling the string statically |

## 💡 Lessons learned

- "Not stripped" does not mean "easy": the secret strings were never readable blobs in `.rodata` for a naive `strings` scan. They only exist for an instant on the stack, assembled from immediates across several instructions.
- A nested loop with huge bounds and a single matching case is an easy way to look expensive to brute-force at runtime, while being trivial to read statically: every bound and the matching value sit in plain sight as immediates.
- Remember little-endian when decoding immediates: the lowest byte comes first in memory.
- Verifying by running the binary once, after the static analysis, confirms the logic without needing a debugger.

## 🧰 Tools used

- `file`, `objdump -d -M intel` (static disassembly)
- Manual reconstruction of stack-built strings and loop bounds from the immediate operands
- One confirmation run of the binary with the recovered username

---

<div align="center">

**exploitcartel ⚡ the secret was never hidden, only scattered**

</div>
