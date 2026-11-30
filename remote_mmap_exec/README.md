# Remote Anonymous Mapping and RW-to-RX Execution

This controlled x86_64 lab demonstrates a complete anonymous-memory staging
lifecycle inside a child process. The injector temporarily replaces a dedicated
patch slot with `syscall; int3`, then remotely performs:

1. `mmap` for a private read-write page;
2. a ptrace write of a benign marker stub into that page;
3. `mprotect` to change the page from RW to RX;
4. execution of the marker stub followed by an `INT3` stop;
5. `munmap` to remove the temporary page;
6. restoration and verification of registers, patch bytes, and marker data.

The victim then answers `SIGUSR1` and exits normally with its original marker.
The lab never requests a simultaneously writable and executable mapping.

## Negative case

`victim-process/seccomp_denied` installs a seccomp filter that returns `EACCES`
when `mprotect` requests `PROT_EXEC`. The injector asserts that:

- the initial RW mapping and benign staging succeed;
- the executable transition is rejected;
- the mapping remains RW;
- the marker remains unchanged;
- the mapping is removed and the victim resumes normally.

The filter checks `AUDIT_ARCH_X86_64` before examining the syscall number and
protection argument. It is a narrow test fixture, not a general sandbox policy.

## Build and test

```bash
make
make test
```

Expected output includes:

```text
[+] Created remote RW mapping at 0x...
[+] Changed the staged mapping from RW to RX
[+] Executed the benign marker stub and regained control
[+] Seccomp rejected the executable transition with EACCES
[+] Restored registers, patch bytes, and marker; removed mapping
```

The test returns status 77 when an outer security policy prevents the controlled
parent-child ptrace or mapping operation.

## Detection ideas

- Correlate ptrace register changes with target-side `mmap`, `mprotect`, and
  `munmap` calls.
- Record anonymous VMA permission transitions, especially RW to RX shortly
  after cross-process writes.
- Distinguish a temporary mapping that is later removed from persistent
  executable anonymous memory.
- Preserve the source PID, target PID, target TID, destination address, and
  mapping lifetime.

## References

- [`mmap(2)`](https://man7.org/linux/man-pages/man2/mmap.2.html)
- [`mprotect(2)`](https://man7.org/linux/man-pages/man2/mprotect.2.html)
- [`ptrace(2)`](https://man7.org/linux/man-pages/man2/ptrace.2.html)
- [Linux seccomp filter documentation](https://docs.kernel.org/userspace-api/seccomp_filter.html)
