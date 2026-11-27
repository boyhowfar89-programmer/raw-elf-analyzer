# 🔍 Raw ELF-64 Binary Analyzer & Security Auditor

A zero-dependency command-line binary parser and exploit-mitigation auditor written in pure C (`C11`) for Linux x86-64/ARM systems. Built from scratch using POSIX `mmap()` memory mapping and `<elf.h>` struct overlays—without relying on `libelf` or external wrappers.

![Demo Output](assets/demo.png)

## ⚡ Features
* **Zero-Copy Binary Loading:** Maps target binaries directly into virtual memory via `open()`, `fstat()`, and `mmap()` with strict bounds checking against truncated headers.
* **ELF-64 Header Dissection:** Validates ELF magic signatures (`\x7fELF`), architecture class (`ELFCLASS64`), machine ISA, entry point virtual address, and table offsets.
* **Section Header & String Table Resolution:** Dynamically resolves `.shstrtab` offsets to map virtual addresses, file offsets, and byte sizes for `.text`, `.rodata`, `.data`, `.bss`, and `.symtab`.
* **Exploit Mitigation Security Audit (`checksec`-style):**
  * **PIE / ASLR Check:** Verifies `ET_DYN` vs. fixed-base `ET_EXEC` headers.
  * **NX (No-Execute) Stack Check:** Inspects `PT_GNU_STACK` segment flags for executable stack permissions (`PF_X`).
  * **W^X (Write XOR Execute) Detection:** Scans all `PT_LOAD` segments for dangerous `RWX` permissions commonly used by shellcode loaders and packed malware.

## 🏗️ Architecture
```text
Raw-ELF-Analyzer/
├── include/
│   ├── analyzer.h   # Shared ElfContext state & module interfaces
│   └── colors.h     # ANSI terminal formatting macros
├── src/
│   ├── main.c       # CLI entry point, bounds checks, and mmap lifecycle
│   ├── parser.c     # ELF Header & Section Header (.shstrtab) parser
│   └── audit.c      # Program Header segment & security mitigation auditor
├── samples/         # Test C source and compiled ELF binaries
└── Makefile         # Automated build & test targets
```

## 🚀 Quick Start
```bash
# Build the binary
make

# Run against a compiled ELF target
./elf-analyzer samples/test1

# Clean build artifacts
make clean
```

## 🛡️ Example Security Test
Test the auditor against a deliberately insecure binary compiled without ASLR and with an executable stack:
```bash
gcc -z execstack -no-pie samples/test1.c -o samples/vuln_test
./elf-analyzer samples/vuln_test
```

