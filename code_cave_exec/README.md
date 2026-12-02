# Reversible Executable Code-Cave Lab

This controlled x86_64 lab demonstrates temporary execution from an unused
range inside the victim's existing file-backed executable mapping. The victim
links a dedicated 64-byte NOP-filled range that is not a function and is never
reached during normal execution.

The injector:

1. attaches only to the child it created;
2. validates that the published range belongs to a readable, executable, and
   non-writable mapping;
3. confirms that its bytes match the corresponding offset in `/proc/<pid>/exe`;
4. saves the cave, marker, and complete general-purpose register state;
5. temporarily installs a benign marker stub and redirects RIP to it;
6. regains control through `INT3` and observes the mapping diverge from the
   backing ELF;
7. restores and verifies the cave, marker, and registers before detach; and
8. lets the victim independently verify its linked bytes after resume.

The temporary register set clears `orig_rax` so a syscall interrupted by the
attach is not restarted at the redirected address. The original syscall and
register state are restored before detach.

The paired non-dumpable victim publishes the same range after calling
`PR_SET_DUMPABLE(0)`. Its test requires `PTRACE_ATTACH` to fail with `EPERM` or
`EACCES` and never writes the cave.

## Build and test

```bash
make
make test
```

Expected success evidence includes:

```text
[+] Verified a pristine cave in a file-backed r-x mapping
[+] Temporary cave bytes diverge from the backing ELF
[+] Benign cave stub executed and returned through INT3
[+] Cave, marker, and registers match their original state
[+] Kernel denied access to the non-dumpable cave
```

The successful path returns status 77 if the environment blocks the ordinary
parent-child ptrace relationship. The test treats that as a skip and never
weakens Yama or another host control.

## What this represents

Code-cave and unused-code techniques reuse already executable address space,
so they do not require a new mapping or an RW-to-RX transition. They still
produce high-signal cross-process writes and temporary differences between a
file-backed executable mapping and its backing file.

This safe adaptation does not scan arbitrary binaries for candidate padding,
target an external PID, retain modified bytes, or execute a general-purpose
payload. The purpose-built victim publishes one exact range and the payload
only writes a fixed marker.

## Detection ideas

- Correlate ptrace writes with a destination in an existing executable mapping.
- Compare the affected page with the corresponding bytes in the backing ELF.
- Record the register redirect, `SIGTRAP`, reverse writes, and detach sequence.
- Distinguish restored executable-page changes from new anonymous executable
  mappings while treating both as security-relevant.

## References

- [linux-prinj unused-code and code-cave PoCs](https://github.com/antifob/linux-prinj)
- [Akamai Linux Process Injection research](https://www.akamai.com/blog/security-research/the-definitive-guide-to-linux-process-injection)
- [`ptrace(2)`](https://man7.org/linux/man-pages/man2/ptrace.2.html)
- [`PR_SET_DUMPABLE(2const)`](https://man7.org/linux/man-pages/man2/PR_SET_DUMPABLE.2const.html)
