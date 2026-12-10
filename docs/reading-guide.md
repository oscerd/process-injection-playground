# Reading Guide

This path connects each lab to the platform documentation and research needed
to understand it. Read the primary documentation first, then use technique
articles to compare implementations and defensive observations.

## 1. Learn the Linux access model

Start here before comparing write primitives:

1. [`ptrace(2)`](https://man7.org/linux/man-pages/man2/ptrace.2.html), especially
   the request descriptions and ptrace access-mode algorithm.
2. [`credentials(7)`](https://man7.org/linux/man-pages/man7/credentials.7.html)
   for real, effective, saved, and filesystem IDs and capabilities.
3. [`PR_SET_DUMPABLE(2const)`](https://man7.org/linux/man-pages/man2/PR_SET_DUMPABLE.2const.html)
   for the target-side property exercised by the negative lab.
4. [Yama](https://www.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html) for
   relationship-based restrictions beyond ordinary credential checks.
5. [The `/proc` filesystem](https://www.kernel.org/doc/html/latest/filesystems/proc.html)
   for process visibility and `/proc/<pid>/mem` access.
6. [`pidfd_open(2)`](https://man7.org/linux/man-pages/man2/pidfd_open.2.html) and
   [`pidfd_getfd(2)`](https://man7.org/linux/man-pages/man2/pidfd_getfd.2.html)
   for stable process references and descriptor duplication under a ptrace
   access-mode check.

Then run `process_vm_writev` with the marker and non-dumpable victims. The
contrast makes the common access model visible without introducing executable
payloads.

## 2. Separate observation, writing, and execution

Read [`process_vm_readv(2)` and `process_vm_writev(2)`](https://man7.org/linux/man-pages/man2/process_vm_readv.2.html),
then compare these repository cases:

| Case | Access or observation | Remote write | Execution change |
| --- | --- | --- | --- |
| `ptrace_seize` | Yes | No | No |
| `ptrace_traceme` | Opt-in child tracing | No | RIP selects existing code |
| `ptrace_restore` | Yes | Temporary code and data | Trap, restore, detach, and resume |
| `code_cave_exec` | Yes | Existing file-backed RX padding | Marker stub, trap, backing-file reconciliation, and resume |
| `remote_mmap_exec` | Yes | Syscall slot plus anonymous RW page | RW-to-RX transition, marker stub, trap, unmap, and resume |
| `signal_handler_hijack` | Yes | Temporary syscall slot and action scratch | Kernel signal action selects existing code on `SIGUSR2` |
| `thread_hijack` | Every TID | One shared patch slot and marker | One selected worker traps; group later resumes |
| `vdso_hijack` | Yes | One VDSO function | Victim calls modified then restored VDSO code |
| entry-point-stomping victim | Exec-time child tracing | Initial code bytes | Resume after the exec stop |
| marker victim | Yes | Data only | No |
| function-pointer victim | Yes | Control-flow data | Reuses an existing callback |
| GOT victim | Yes | One ELF jump slot | Reuses an existing callback |
| stack-return victim | Yes | One saved return address | Function epilogue executes an existing callback |
| `.fini_array` victim | Yes | One ELF termination pointer | Normal exit executes an existing callback |
| raw ptrace lab | Yes | Instruction bytes | Changes RIP |
| `dlopen_inject` | Yes | Temporary call stub and path | Calls the target loader |
| `gdb_dlopen` | Debugger-controlled launch | GDB-managed inferior call frame | Existing target wrapper calls the loader |
| `remote_memfd_dlopen` | Yes | Temporary syscall/call stub, path, and stack | Creates or reuses backing storage, then calls the loader |
| `seccomp_notify_fd` | Cooperative listener relationship | Supervisor installs a populated descriptor, not target memory | Target accepts the syscall result and calls the loader |

This vocabulary prevents a syscall alert, a memory write, and completed code
execution from being treated as equivalent events.

The ptrace manual explicitly defines a tracee as one thread. Use
`thread_hijack` to connect that rule to `/proc/<pid>/task`, stop-the-world
coordination, selected-thread register state, and group-wide detach behavior.
Then read [`sigaction(2)`](https://man7.org/linux/man-pages/man2/rt_sigaction.2.html)
and use `signal_handler_hijack` to compare a kernel-managed execution trigger
with the userspace pointers in the GOT, stack, and `.fini_array` examples.

## 3. Compare staging surfaces and permissions

Read [`mmap(2)`](https://man7.org/linux/man-pages/man2/mmap.2.html) and
[`mprotect(2)`](https://man7.org/linux/man-pages/man2/mprotect.2.html), then run
both `remote_mmap_exec` victims. Record the RW mapping, staged bytes, successful
or denied RX transition, execution result, and eventual `munmap`.

Run `code_cave_exec` beside that pair. It begins with executable space rather
than allocating RW memory, so record the ptrace write and live-versus-backing
byte difference instead of looking for `mmap` or `mprotect`.

Next use the [staging-surface guide](staging-surfaces.md) to compare that
anonymous mapping with disk-backed and memfd-backed loader paths. Pay attention
to whether content is written through target memory, a procfs descriptor, or a
pidfd duplicate, and whether the final artifact is removed or retained.

Read [`seccomp_unotify(2)`](https://man7.org/linux/man-pages/man2/seccomp_unotify.2.html)
and the [kernel seccomp documentation](https://docs.kernel.org/userspace-api/seccomp_filter.html),
then run both `seccomp_notify_fd` modes. Separate filter installation, listener
transfer, notification validation, descriptor installation, and the target's
later loader call. The lab never uses `SECCOMP_USER_NOTIF_FLAG_CONTINUE`.

## 4. Learn ELF and the runtime linker

Use these in order:

1. [ELF Object File Format](https://gabi.xinuos.com/elf.pdf), especially program
   loading, dynamic sections, relocations, and symbol tables.
2. [`ld.so(8)`](https://man7.org/linux/man-pages/man8/ld.so.8.html) for search
   order, loader environment variables, and secure-execution behavior.
3. [`dlopen(3)`](https://man7.org/linux/man-pages/man3/dlopen.3.html) and
   [`dlsym(3)`](https://man7.org/linux/man-pages/man3/dlsym.3.html) for explicit
   runtime loading and symbol lookup.
4. [GNU C Library audit module loading](https://sourceware.org/glibc/manual/latest/html_node/Audit-Module-Loading.html)
   and [audit callbacks](https://sourceware.org/glibc/manual/latest/html_node/Audit-API-Callbacks.html)
   for `LD_AUDIT` namespaces and callback contracts.
5. [GNU C Library dynamic-linker hardening](https://sourceware.org/glibc/manual/latest/html_node/Dynamic-Linker-Hardening.html)
   for robustness trade-offs around late loading, interposition, and auditing.
6. [GNU `ld` options](https://sourceware.org/binutils/docs/ld/Options.html) for
   `-z relro`, `-z now`, and `-z norelro` in the paired ELF control-flow labs.

Run `ld_preload`, `ld_audit`, `memfd_dlopen`, `remote_memfd_dlopen`,
`seccomp_notify_fd`, `gdb_dlopen`, and `fini_array_hijack` after reading this
section. Record which examples change
resolution, merely observe it, explicitly ask the loader to add an object, or
change a callback consumed at exit. For the remote comparison, also record
which temporary state is restored and which library mapping remains.

## 5. Compare implementation research

- Ori David, [The Definitive Guide to Linux Process Injection](https://www.akamai.com/blog/security-research/the-definitive-guide-to-linux-process-injection),
  pairs a broad technique survey with public reference implementations.
- Rory McNamara, [Linux Based Inter-Process Code Injection Without Ptrace](https://www.levelblue.com/blogs/spiderlabs-blog/linux-based-inter-process-code-injection-without-ptrace-2/),
  explores `/proc/<pid>/mem` and related interfaces while highlighting the
  difference between avoiding the ptrace syscall and avoiding ptrace policy.
- rb, [Pure In-Memory (Shell)Code Injection in Linux Userland](https://deepsec.net/docs/Slides/2018/Pure_In-Memory_%28Shell%29Code_Injection_in_Linux_Userland_reenz0h.pdf),
  covers memory-backed staging and user-space loading concepts.
- Aseem Jakhar, [Jugaad: Run-time Thread Injection](https://magazine.hitb.org/wp-content/uploads/2021/05/HITB-Ezine-Issue-006.pdf),
  provides historical context for ptrace-driven thread manipulation.
- Philippe Grégoire, [linux-prinj](https://github.com/antifob/linux-prinj),
  provides compact PoCs for stack spraying, hollowing, unused executable areas,
  and GOT/PLT redirection.
- David Buchanan, [dlinject](https://github.com/DavidBuchanan314/dlinject),
  demonstrates a restoration-oriented `/proc/<pid>/mem`, stack-pivot, and
  shared-object loading chain without invoking the ptrace syscall.
- Kyle Avery, [Linux Process Injection via Seccomp Notify](https://www.outflank.nl/blog/2025/12/09/seccomp-notify-injection/),
  explores user-notification response and descriptor manipulation. The
  repository adaptation narrows this to an opt-in child and a validated benign
  `memfd_create` request.
- The [GDB inferior-call documentation](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Calling.html)
  explains how a debugger invokes target functions. Compare that legitimate
  mechanism with Elastic's GDB process-hooking analytic and retain the target,
  function, path, and authorization context.

The [literature and PoC coverage map](literature-map.md) records which ideas are
already represented, which were deliberately narrowed, and which remain future
work.

The [field-reporting guide](field-reporting.md) separates confirmed telemetry,
named malware analysis, PoCs, and detection research, and explains the narrower
meaning of Linux process hollowing examples.

Treat implementation articles as environment-specific starting points. Check
their architecture, kernel, libc, compiler, and security-control assumptions
before reproducing a result.

## 6. Study detection and mitigations

1. Use the relevant [MITRE ATT&CK T1055](https://attack.mitre.org/techniques/T1055/)
   sub-technique page for vocabulary, procedures, and data sources.
2. Follow this repository's [detection lab](detection-lab.md) to collect syscall,
   ancestry, mapping, and loader evidence.
3. Use the [mitigation matrix](mitigation-matrix.md) to choose a control and an
   expected negative result.
4. Compare those results with detection engineering material from
   [Red Canary](https://redcanary.com/threat-detection-report/techniques/process-injection/),
   [Elastic](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/linux/credential_access_gdb_process_hooking),
   and [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1055.009/T1055.009.md).

The goal is a correlated story: who accessed which target, which state changed,
how execution followed, what was restored, and which policy allowed or denied
the chain.
