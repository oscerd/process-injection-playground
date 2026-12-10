# Roadmap

The roadmap prioritizes reproducibility and defensive value before increasingly
fragile injection variants.

## Foundation

- [x] Add a repository-level build entry point.
- [x] Add a deterministic, benign automated lab.
- [x] Document lifecycle, write primitive, execution trigger, and recovery
      separately.
- [x] Document backing objects, staging interfaces, permission transitions, and
      retained artifacts separately.
- [x] Add curated research and an initial detection lab.
- [x] Separate field observations, malware analysis, PoCs, and detection-only
      reporting.
- [ ] Replace duplicated `/proc/<pid>/maps`, PID parsing, and ptrace helpers with
      a small shared library.
- [ ] Standardize every lab on `make`, `make test`, and `make clean`.
- [ ] Add CI for GCC and Clang on x86_64.

## Reliability and negative cases

- [x] Add a save/trap/restore test proving that the target remains alive.
- [x] Add a non-dumpable victim with an asserted denied-access result.
- [x] Add a seccomp-denied executable permission transition.
- [x] Add a seccomp-denied signal-action modification.
- [ ] Add denied-access modes for namespaces and LSM policy.
- [x] Add a deterministic multi-threaded victim and whole-group recovery.
- [ ] Add clone races and asynchronous signal interruption during tracing.
- [x] Add a Partial versus Full RELRO executable comparison.
- [ ] Test PIE, NX, stripped binaries, static linking, glibc, and musl where
      relevant.
- [ ] Add sanitizers and fuzz tests for maps/ELF parsers.

## Technique coverage

- [x] Add the `process_vm_writev` memory-write primitive.
- [x] Compose `process_vm_writev` with a separately testable execution trigger.
- [x] Add a targeted GOT overwrite lab and Full RELRO blocked case.
- [x] Add a `.fini_array` exit-callback lab and Full RELRO blocked case.
- [x] Add an opt-in `PTRACE_TRACEME` register-redirection lab.
- [x] Compare `PTRACE_SETREGS` with targeted `PTRACE_POKEUSER` writes.
- [x] Add a controlled stack return-address overwrite lab.
- [x] Add a controlled exec-time entry-point-stomping hollowing analogue.
- [x] Add a procfs read-only mapping write and non-dumpable denial pair.
- [x] Add `PTRACE_SEIZE` and compare its stop behavior with `PTRACE_ATTACH`.
- [x] Add a non-modifying `LD_AUDIT` loader instrumentation lab.
- [x] Add in-process `memfd`-backed shared-object staging.
- [x] Add an on-disk versus inherited-`memfd` remote `dlopen` comparison.
- [x] Add a target-created `memfd` mode with reversible remote syscalls.
- [x] Compare procfs and `pidfd_getfd` staging of a target-created memfd.
- [x] Add reversible anonymous `mmap`, RW-to-RX, execution, and `munmap`.
- [x] Add reversible kernel signal-action redirection and restoration.
- [x] Add a reversible VDSO function-replacement lab mapped to T1055.014.
- [x] Add reversible executable-padding reuse with backing-file reconciliation.
- [x] Add seccomp user-notification as an experimental controlled-launch lab.
- [x] Add a GDB-based example as a legitimate-tool comparison.

## Portability

- [ ] Introduce an architecture abstraction for register access and payloads.
- [ ] Port the core ptrace labs to AArch64.
- [ ] Run architecture-independent labs on both x86_64 and AArch64 CI runners.
