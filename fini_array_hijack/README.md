# `.fini_array` Exit-Callback Redirection

This lab treats an ELF termination-function entry as another process-injection
surface. A controlled parent uses `process_vm_writev(2)` to replace one
`.fini_array` pointer with an existing benign callback in its child. The child
then exits normally, so the runtime consumes the pointer and demonstrates the
execution trigger without staging executable bytes.

Two builds make the mitigation boundary explicit:

1. `victim-process/no_relro` is linked with `-z norelro`. Its dedicated
   `.fini_array` entry remains writable, the replacement succeeds, and the
   redirected callback reports `R`.
2. `victim-process/full_relro` is linked with `-z relro -z now`. The entry is in
   the read-only-after-relocation segment, the remote write must fail with
   `EFAULT`, and the original callback reports `N`.

The injector reads the slot before and after the write, checks the exact
expected value, and accepts only a child it started itself. This is a narrow,
deterministic teaching example rather than a general ELF scanner or arbitrary
PID injector.

## Build and test

```bash
make
make test
```

Expected output includes:

```text
[+] Replaced the writable entry with an existing callback
[+] Redirected termination callback ran
[+] Full RELRO rejected the write and preserved the entry
[+] Normal termination callback ran
```

An outer sandbox can deny `process_vm_readv` or `process_vm_writev` before the
mapping permission is evaluated. In that case, the test reports a skip instead
of weakening the host policy.

## Why this is a distinct surface

`.fini_array` stores addresses of functions to run during normal process
termination. It differs from a GOT slot, saved return address, or live register
because the trigger is deferred until the runtime performs orderly shutdown.
The write primitive is still `process_vm_writev`; the new part is the
control-flow surface and trigger.

The lab maps to the broad MITRE ATT&CK Process Injection technique, T1055.
ATT&CK does not currently define a Linux `.fini_array` sub-technique, so the
repository does not assign a more specific identifier.

## Detection ideas

- Alert on cross-process memory writes into an ELF mapping's `.fini_array`
  range, especially when followed by the target exiting normally.
- Correlate `process_vm_writev`, `/proc/<pid>/mem`, or ptrace writes with the
  source and target process relationship.
- Record the destination VMA permissions. A successful write to this entry
  implies a build without the relevant RELRO protection or a stronger write
  primitive that bypasses ordinary VMA permissions.
- Prefer Full RELRO for dynamically linked executables and verify the presence
  of `PT_GNU_RELRO` during build or deployment checks.

## References

- [System V ABI: ELF Object File Format](https://gabi.xinuos.com/elf.pdf)
- [GNU `ld` options: `-z relro`, `-z now`, and `-z norelro`](https://sourceware.org/binutils/docs/ld/Options.html)
- [`process_vm_readv(2)` and `process_vm_writev(2)`](https://man7.org/linux/man-pages/man2/process_vm_readv.2.html)
