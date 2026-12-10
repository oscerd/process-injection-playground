# Technique and Capability Matrix

This matrix separates lifecycle, memory-write primitive, execution trigger, and
recovery. Those dimensions are often conflated under the single term “process
injection,” which makes examples difficult to compare.

| Lab | Lifecycle | Writer or loader | Execution trigger | Architecture | Typical access requirement | Recovery |
| --- | --- | --- | --- | --- | --- | --- |
| `ptrace` | Existing process | `PTRACE_POKETEXT` | RIP changed with `PTRACE_SETREGS` | x86_64 | ptrace attach permitted | No; target state is overwritten |
| `ptrace_seize` | Existing child | `PTRACE_SEIZE` and `PTRACE_INTERRUPT` | None | Generally architecture-neutral | ptrace seize permitted | Tracee is detached without memory or register changes |
| `ptrace_traceme` with `SETREGS` | Opt-in child | Register set replaced with `PTRACE_SETREGS` | RIP selects an existing function | x86_64 | Child permits its parent with `PTRACE_TRACEME` | No restoration; selected benign function exits |
| `ptrace_traceme` with `POKEUSER` | Opt-in child | RIP and RSP user-area fields written individually | RIP selects an existing function | x86_64 | Child permits its parent with `PTRACE_TRACEME` | No restoration; selected benign function exits |
| `ptrace_restore` | Existing child | Dedicated code slot, data marker, and registers changed with ptrace | Temporary stub writes a marker and traps with `INT3` | x86_64 | Parent-child ptrace attach permitted | Code, marker, and registers are read back and verified before detach; child resumes normally |
| `code_cave_exec` | Existing child | Ptrace temporarily replaces a published NOP-filled range in the file-backed RX mapping | RIP enters the cave stub and it traps with `INT3` | x86_64, non-PIE victim | Parent-child ptrace attach permitted | Cave bytes are compared with the backing ELF before staging and after restoration; marker and registers are also restored |
| `code_cave_exec`, non-dumpable denial | Existing child | Denied attach before any executable bytes are written | None | x86_64 | Target deliberately calls `PR_SET_DUMPABLE(0)` | `EPERM` or `EACCES` is asserted and the child is terminated unchanged |
| `remote_mmap_exec` | Existing child | Remote `mmap`, ptrace staging into RW memory, then remote `mprotect` to RX | RIP enters the anonymous mapping and the stub traps with `INT3` | x86_64 | Parent-child ptrace attach and executable transition permitted | Remote `munmap`, marker restoration, patch restoration, register restoration, and resumed child are asserted |
| `remote_mmap_exec`, seccomp denial | Existing child | RW mapping and staging succeed; target filter rejects `mprotect(PROT_EXEC)` | None | x86_64 | Ptrace permitted; target deliberately denies the permission transition | `EACCES`, unchanged marker, RW permissions, removal, and resumed child are asserted |
| `signal_handler_hijack` | Existing child | Remote `rt_sigaction` selects an existing benign callback while preserving flags, restorer, and mask | Injector detaches and delivers `SIGUSR2` | x86_64 | Parent-child ptrace attach and target-side `rt_sigaction` permitted | Original kernel action, patch bytes, scratch bytes, and registers are restored and verified |
| `signal_handler_hijack`, seccomp denial | Existing child | Target filter rejects the remote `rt_sigaction` query | Ordinary signal still selects the original callback | x86_64 | Ptrace permitted; target deliberately denies `rt_sigaction` | `EACCES`, restored trace state, and preserved original handler are asserted |
| `thread_hijack` | Stable four-TID child | Every TID seized and stopped; one worker's code, data, and registers changed | Selected worker traps with `INT3` while siblings remain stopped | x86_64, POSIX threads | Ptrace seize permitted for every TID | Selected state restored and verified; every TID detached and resumed |
| `vdso_hijack` | Existing child | Eight bytes at `__vdso_gettimeofday` replaced with ptrace | Victim directly calls the modified VDSO function | x86_64 with named VDSO export | Parent-child ptrace attach permitted | Original VDSO bytes restored and normal function result asserted |
| `process_hollowing` entry stomp | Exec-stopped child | `PTRACE_POKETEXT` replaces bytes at initial RIP | Child continues at the modified entry point | x86_64 | Child requests tracing before `exec` | No restoration; benign replacement exits with marker 42 |
| `proc_mem` | Existing process | Write to `/proc/<pid>/mem` | RIP changed with `PTRACE_SETREGS` | x86_64 | procfs memory access and ptrace attach permitted | No; target state is overwritten |
| `proc_mem` read-only marker | Existing child | Positioned write to `/proc/<pid>/mem` | None | Generally architecture-neutral | Ptrace access-mode check permits opening the file; kernel permits force override | Not needed; victim observes benign data and exits |
| `proc_mem` non-dumpable | Existing child | Denied open of `/proc/<pid>/mem` | None | Generally architecture-neutral | Target opts out with `PR_SET_DUMPABLE=0` | Not needed; denial and unchanged marker are asserted |
| `process_vm_writev` marker | Existing child or permitted PID | `process_vm_writev` into writable data | None | Architecture-neutral | ptrace access-mode check permits the writer | Not needed; target observes a data marker and exits normally |
| `process_vm_writev` function pointer | Existing child | `process_vm_writev` into writable data | Target's next indirect call | Common Linux ABIs | ptrace access-mode check permits the writer | Not needed; target executes a pre-existing benign callback and exits normally |
| `process_vm_writev` non-dumpable | Existing child | Denied `process_vm_writev` attempt | None | Architecture-neutral | Target opts out with `PR_SET_DUMPABLE=0` | Not needed; denial and unchanged marker are asserted |
| `process_vm_writev` GOT, Partial RELRO | Existing child | Targeted write to the `puts` jump slot | Target's next `puts` call | ELF64, non-PIE example | Cross-process access permitted and jump slot remains writable | Not needed; target executes a pre-existing benign callback and exits normally |
| `process_vm_writev` GOT, Full RELRO | Existing child | Denied write to the read-only `puts` jump slot | None | ELF64, non-PIE example | Cross-process access permitted; mapping rejects the write | Not needed; `EFAULT` and unchanged binding are asserted |
| `process_vm_writev` stack return | Existing child | One saved return address in a live frame | Function epilogue consumes the changed slot with `ret` | x86_64 | ptrace access-mode check permits the writer | No restoration; existing benign callback exits |
| `.fini_array`, no RELRO | Existing child | `process_vm_writev` replaces one termination-function pointer | Runtime consumes the entry during normal exit | ELF64, non-PIE example | Cross-process access permitted and entry remains writable | Not needed; existing benign callback runs during shutdown |
| `.fini_array`, Full RELRO | Existing child | Denied write to the protected termination-function pointer | Normal callback remains selected | ELF64, non-PIE example | Cross-process access permitted; mapping rejects the write | Not needed; `EFAULT`, unchanged entry, and normal callback are asserted |
| `dlopen_inject` | Existing process | `PTRACE_POKETEXT` | Temporary stub calls `dlopen` | x86_64, glibc | ptrace attach permitted; compatible libc | Patched instruction bytes and registers are restored; loaded library remains |
| `gdb_dlopen` | Debugger-controlled child | GDB creates an inferior call to a target wrapper; the wrapper uses `dlopen` and `dlsym` | Debugger-managed call frame executes existing target and loader code | x86_64, GDB, dynamic glibc target | GDB launch and ptrace tracing permitted | GDB restores its call frame; victim validates result 42 and unloads the object |
| `gdb_dlopen`, seccomp denial | Debugger-controlled child | Same inferior call reaches `dlopen`, but the target filter returns `EACCES` for `openat` | No library code executes | x86_64, GDB, seccomp | Target deliberately installs the filter before the breakpoint | GDB and victim assert the failed load and absence of a retained handle |
| `remote_memfd_dlopen`, disk | Existing child | Ptrace call stub, pathname storage, and dedicated stack | Remote `dlopen` call and ELF constructor | x86_64, glibc | Parent-child ptrace attach permitted; compatible libc | Patch, path, stack, and registers restored; file-backed library remains loaded |
| `remote_memfd_dlopen`, inherited memfd | Controlled child inheriting a populated memfd | Same ptrace call stub with `/proc/self/fd/<fd>` | Remote `dlopen` call and ELF constructor | x86_64, glibc | Same ptrace access plus parent-side `memfd_create` | Patch, path, stack, and registers restored; loaded mapping and inherited descriptor remain |
| `remote_memfd_dlopen`, target plus procfs | Existing controlled child | Remote `memfd_create`, `/proc/<pid>/fd` staging, remote `dlopen`, and remote `close` | Remote loader call and ELF constructor | x86_64, glibc | Ptrace, target-side `memfd_create`, and procfs descriptor access | Patch, path, stack, and registers restored; descriptor closed; loaded mapping remains |
| `remote_memfd_dlopen`, target plus pidfd | Existing controlled child | Remote `memfd_create`, `pidfd_getfd` staging, remote `dlopen`, and remote `close` | Remote loader call and ELF constructor | x86_64, glibc | Ptrace, target-side `memfd_create`, `pidfd_open`, and `pidfd_getfd` | Positioned writes preserve the shared offset; descriptor closes; restored state and loaded mapping are asserted |
| `seccomp_notify_fd`, injected response | Cooperative controlled child | Target installs a user-notification filter; supervisor atomically installs its populated memfd with `SECCOMP_IOCTL_NOTIF_ADDFD` | Target treats the supervised syscall result as a descriptor and calls `dlopen` | x86_64, Linux 5.14 or later for atomic add-fd and send | Target opts into filtering and transfers the listener with `SCM_RIGHTS` | Constructor marker, exported result, child exit, and descriptor close are asserted |
| `seccomp_notify_fd`, denial | Cooperative controlled child | Supervisor returns `EACCES` for the same filtered `memfd_create` request | None | x86_64 with seccomp user notification | Same opt-in listener relationship | Exact errno and clean child exit are asserted; no object is loaded |
| `ld_preload` | Controlled launch | ELF dynamic loader | Constructor and symbol resolution | Generally architecture-neutral | Control of the new process environment | Not applicable |
| `ld_audit` | Controlled launch | GNU runtime-linker audit API | Audit callbacks observe object loading and symbol binding | Common GNU/Linux ABIs | Control of the new process environment | Not applicable; original binding is preserved |
| `memfd_dlopen` | Current process | `memfd_create`, `/proc/self/fd`, and `dlopen` | Constructor and exported function | Generally architecture-neutral | Ability to create a memfd and load an ELF object | Handle is closed normally; mapping is removed by `dlclose` |

## ATT&CK mapping notes

- Ptrace-based modification maps directly to
  [T1055.008, Ptrace System Calls](https://attack.mitre.org/techniques/T1055/008/).
  The remote anonymous-mapping lab remains in this category because ptrace
  stages its syscall stub and payload and redirects RIP.
- The `vdso_hijack` lab isolates reversible code modification inside `[vdso]`.
  It maps to the VDSO surface in
  [T1055.014](https://attack.mitre.org/techniques/T1055/014/) but does not
  reproduce the broader GOT and shared-object loading chain described there.
- The `process_hollowing` lab is a Linux entry-point-stomping analogue built
  from ptrace operations. MITRE's
  [T1055.012, Process Hollowing](https://attack.mitre.org/techniques/T1055/012/)
  procedures and detection strategy are Windows-oriented, so do not claim an
  exact mapping without describing the Linux lifecycle.
- `/proc/<pid>/mem` manipulation maps to
  [T1055.009, Proc Memory](https://attack.mitre.org/techniques/T1055/009/).
- `process_vm_writev` does not currently have a dedicated ATT&CK sub-technique;
  use the parent [T1055](https://attack.mitre.org/techniques/T1055/) and describe
  the actual execution trigger when one is present. This applies to the GOT,
  saved-return, and `.fini_array` examples.
- Linux `LD_PRELOAD` maps to
  [T1574.006, Dynamic Linker Hijacking](https://attack.mitre.org/techniques/T1574/006/).
- `LD_AUDIT` belongs to the same dynamic-linker environment family, but this
  repository's audit module only observes loader events and preserves the
  selected symbol address. It is instrumentation rather than hijacking.
- GDB is a legitimate debugger whose inferior calls compose ptrace control
  with functions already present in the target. Its presence does not establish
  malicious intent; ancestry, authorization, called functions, and resulting
  mappings are required context.
- In-process loading from an anonymous file is closer to
  [T1620, Reflective Code Loading](https://attack.mitre.org/techniques/T1620/)
  than T1055 because no separate process is modified.
- The seccomp user-notification lab mediates a syscall for an explicitly
  cooperating child and supplies a descriptor that the child chooses to load.
  It is related to descriptor-injection and memory-backed-loading research, but
  it is not evidence that an arbitrary live process was injected.
- [T1055.001](https://attack.mitre.org/techniques/T1055/001/) describes Windows
  DLL injection and should not be used merely because a Linux lab loads a shared
  object.

## Access is shared across several interfaces

The labels “without ptrace” or “ptrace-less” can be misleading. Opening
`/proc/<pid>/mem`, calling `process_vm_writev`, and duplicating a target file
descriptor with `pidfd_getfd` are governed by kernel ptrace access-mode checks
even when the injector never invokes the `ptrace` system call. Credentials,
dumpability, capabilities, Yama, and other Linux Security Modules can therefore
affect all of these approaches.

## Coverage gaps

The most useful next combinations are:

1. Clone races and signal/syscall interruption in a changing thread group.
2. AArch64 register and instruction-cache handling.
3. PIE and stripped-ELF variants for the current control-flow surfaces.
