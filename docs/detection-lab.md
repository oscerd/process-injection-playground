# Detection Lab

Every injection example should be useful from both sides: what changed in the
target, and what telemetry exposed the change.

Use the controlled `process_vm_writev` example first because it is deterministic
and does not redirect execution:

```bash
make -C process_vm_writev test
```

The test reports a skip when an outer sandbox returns `EPERM`. Check
`NoNewPrivs` and `Seccomp` in `/proc/self/status` when a direct parent-child
write is denied despite otherwise permissive credentials and Yama settings.

## Observe the syscall

If `strace` is available:

```bash
strace -f -e trace=process_vm_writev \
  ./process_vm_writev/inject --spawn ./process_vm_writev/victim-process/sample
```

The useful fields are the writer PID, target PID, remote address, requested
length, result length, and error code. A short or failed write matters: remote
iovecs can cross inaccessible pages and return a partial result.

For ptrace labs, observe the request sequence rather than only the syscall name:

```bash
strace -e trace=ptrace,wait4 \
  ./ptrace/inject <controlled-victim-pid>
```

Do not add `-f` around a lab that must establish its own ptrace relationship.
`strace -f` can follow the child first and make the lab's attach or
`PTRACE_TRACEME` sequence fail. Tracing only the injector exposes its ptrace
requests but not syscalls executed remotely inside the child. Use system-wide
audit or eBPF telemetry when both sides of that sequence are required.

Look for modification requests such as `PTRACE_POKETEXT`, `PTRACE_POKEDATA`,
`PTRACE_POKEUSER`, and `PTRACE_SETREGS`. Legitimate debuggers and crash handlers
are important false-positive sources, so detection should include process
ancestry, executable identity, target identity, and follow-on behavior.

Compare that sequence with the non-modifying observer:

```bash
strace -e trace=ptrace,wait4 \
  ./ptrace_seize/observer --spawn ./ptrace_seize/victim-process/sample
```

The expected sequence is `PTRACE_SEIZE`, `PTRACE_INTERRUPT`, a ptrace stop, and
`PTRACE_DETACH`. No poke or register-write request should appear. This is a
useful reminder that a ptrace event is not, by itself, proof of injection.

Now compare the opt-in execution-redirection sequence:

```bash
strace -e trace=ptrace,wait4 \
  ./ptrace_traceme/redirector --spawn \
  ./ptrace_traceme/victim-process/sample
strace -e trace=ptrace,wait4 \
  ./ptrace_traceme/redirector --pokeuser --spawn \
  ./ptrace_traceme/victim-process/sample
```

The child first issues `PTRACE_TRACEME`. After its deliberate stop, the parent
uses `PTRACE_GETREGS`, a register-write primitive, and `PTRACE_CONT`. One run
replaces the register set with `PTRACE_SETREGS`; the other writes RIP and RSP
individually with `PTRACE_POKEUSER`. Neither run adds an executable mapping, but
RIP changes to an existing function in the victim.

The recovery-oriented sequence is longer:

```bash
strace -e trace=ptrace,wait4 \
  ./ptrace_restore/inject --spawn \
  ./ptrace_restore/victim-process/sample
```

It includes reads of the original state, code and register writes, continuation,
an `INT3` stop, restoration writes, verification reads, and detach. Restoration
reduces the lasting in-memory artifact, but it does not erase the earlier
ptrace sequence from syscall, audit, or endpoint telemetry.

Compare restoration in a file-backed executable cave:

```bash
strace -e trace=ptrace,wait4,kill \
  ./code_cave_exec/injector --spawn \
  ./code_cave_exec/victim-process/sample
./code_cave_exec/injector --expect-denied \
  ./code_cave_exec/victim-process/non_dumpable
```

The successful path adds a destination-specific observation: the modified
range is inside the main executable's established RX mapping and temporarily
differs from the corresponding bytes in `/proc/<pid>/exe`. It creates no new
mapping and makes no permission transition. The second command should stop at
the attach attempt because the victim is non-dumpable.

Now compare a complete thread group:

```bash
strace -e trace=ptrace,wait4,tgkill \
  ./thread_hijack/injector --spawn \
  ./thread_hijack/victim-process/sample
```

The injector reads `/proc/<pid>/task`, sends `PTRACE_SEIZE` and
`PTRACE_INTERRUPT` to every TID, but sends code and register writes only to the
selected worker. A detector should retain the TID as well as the process ID so
that group coordination is not mistaken for four unrelated trace targets.

The negative remote-write case is also executable:

```bash
./process_vm_writev/inject --spawn \
  ./process_vm_writev/victim-process/non_dumpable
```

The victim calls `PR_SET_DUMPABLE=0`; the parent expects `EPERM` or `EACCES` and
also verifies that its marker was not changed.

For a mapping-permission comparison, run the two GOT victims:

```bash
./process_vm_writev/inject --spawn \
  ./process_vm_writev/victim-process/got_partial
./process_vm_writev/inject --spawn \
  ./process_vm_writev/victim-process/got_full
```

The first write changes only the resolved `puts` jump slot. The second reaches
the same stage but receives `EFAULT` because Full RELRO made that slot read-only.
If an outer access policy returns `EPERM` first, the test reports a skip because
that policy masks the mapping-permission experiment.

Apply the same permission comparison to an exit-time control-flow surface:

```bash
./fini_array_hijack/injector --spawn \
  ./fini_array_hijack/victim-process/no_relro
./fini_array_hijack/injector --spawn \
  ./fini_array_hijack/victim-process/full_relro
```

The successful destination is a dedicated `.fini_array` entry. There is no
immediate control-flow change: the redirected callback runs only when the
victim exits normally. The Full RELRO build rejects the same pointer-sized
write with `EFAULT` and later runs the original callback.

The saved-return-address example has the same remote-write syscall but a
different destination and trigger:

```bash
./process_vm_writev/inject --spawn \
  ./process_vm_writev/victim-process/stack_return
```

The remote address is inside the victim's writable stack. Execution changes
later when a normal function epilogue consumes that value with `ret`; there is
no new executable mapping or register-write syscall.

Compare remote-write behavior on a read-only data page:

```bash
./proc_mem/controlled_writer --spawn ./proc_mem/victim-process/read_only
./process_vm_writev/inject --spawn \
  ./process_vm_writev/victim-process/got_full
```

The destinations are different, but both are read-only mappings. The procfs
case can succeed through the kernel's configured force-override behavior, while
`process_vm_writev` returns `EFAULT`. Then run the procfs `non_dumpable` victim
to show that target authorization is still checked before mapping permissions.

Observe the exec-time entry replacement separately:

```bash
./process_hollowing/hollower --spawn \
  ./process_hollowing/victim-process/sample
```

The high-signal sequence is `PTRACE_TRACEME`, `execve`, an exec-time stop,
`PTRACE_GETREGS`, `PTRACE_POKETEXT`, and continuation. A debugger can share much
of that lifecycle, so verify that the entry bytes diverge from the backing file.
Capturing the child-side `PTRACE_TRACEME` and `execve` together requires a
system-wide observer; following the child with `strace -f` would compete with
the trace relationship under test.

Observe the VDSO destination separately:

```bash
strace -e trace=ptrace,wait4,kill \
  ./vdso_hijack/injector --spawn ./vdso_hijack/victim-process/sample
```

The write address belongs to `[vdso]`, not the main executable, heap, stack, or
a newly allocated mapping. The lab restores the original bytes, so a later
snapshot alone will not show the temporary change. Correlate the ptrace write,
signal-driven execution, trap, restoration write, and destination mapping.

Compare remote disk-backed and memfd-backed loader activity:

```bash
strace -e trace=ptrace,memfd_create,openat,wait4 \
  ./remote_memfd_dlopen/inject --mode disk \
  --library ./remote_memfd_dlopen/demo_lib.so \
  --spawn ./remote_memfd_dlopen/victim-process/sample
strace -e trace=ptrace,memfd_create,openat,wait4 \
  ./remote_memfd_dlopen/inject --mode memfd \
  --library ./remote_memfd_dlopen/demo_lib.so \
  --spawn ./remote_memfd_dlopen/victim-process/sample
strace -e trace=ptrace,memfd_create,openat,close,wait4 \
  ./remote_memfd_dlopen/inject --mode target-memfd \
  --library ./remote_memfd_dlopen/demo_lib.so \
  --spawn ./remote_memfd_dlopen/victim-process/sample
strace -e trace=ptrace,pidfd_open,pidfd_getfd,close,wait4 \
  ./remote_memfd_dlopen/inject --mode target-pidfd \
  --library ./remote_memfd_dlopen/demo_lib.so \
  --spawn ./remote_memfd_dlopen/victim-process/sample
```

All cases have an attach, patch, register-write, trap, restoration, and detach
sequence. Inherited memfd mode creates an anonymous file before the child
starts. Both target-created modes execute `memfd_create` and `close` in the
child through temporary syscall stubs. One opens `/proc/<pid>/fd/<fd>` from the
injector, while the other calls `pidfd_open` and `pidfd_getfd`. All three memfd
modes leave a mapping named `memfd:remote-dlopen-demo (deleted)`; disk mode
leaves the ordinary pathname.

Because the commands above trace only the injector, they do not show the
remotely executed target-side `memfd_create` or `close`. Those events require a
non-ptrace system-wide observer. They do show the injector-side procfs or pidfd
staging calls and its ptrace requests.

Compare direct implementations with a standard debugger:

```bash
make -C gdb_dlopen run
make -C gdb_dlopen deny
```

GDB is already the target's tracer, so do not follow the inferior with another
`strace -f` instance. Use system-wide audit or eBPF telemetry to correlate the
GDB parent, trace relationship, named breakpoint, inferior call, target loader
activity, and resulting mapping. The success case adds the benign library and
runs its constructor. The denial case reaches the same wrapper, but the
target's seccomp filter returns `EACCES` for `openat` and no object mapping
appears.

Treat the debugger name as context, not a verdict. Expected development,
diagnostic, and incident-response sessions can produce similar process-control
events. Unexpected ancestry, batch commands, sensitive targets, unusual called
functions, and newly loaded paths make the correlation more useful.

Observe anonymous staging and its denied transition separately:

```bash
strace -e trace=ptrace,wait4 \
  ./remote_mmap_exec/injector --spawn \
  ./remote_mmap_exec/victim-process/sample
./remote_mmap_exec/injector --spawn \
  ./remote_mmap_exec/victim-process/seccomp_denied
```

The success case creates an RW anonymous page, writes the benign stub, changes
the page to RX, executes it, and removes it. The negative case reaches the same
staging point, but the target's seccomp filter returns `EACCES` for
`mprotect(PROT_EXEC)`. System-wide telemetry should correlate the injector's
ptrace activity with target-side `mmap`, `mprotect`, `SIGTRAP`, and `munmap`.

Compare a kernel-managed signal trigger:

```bash
strace -e trace=ptrace,wait4,kill \
  ./signal_handler_hijack/injector --spawn \
  ./signal_handler_hijack/victim-process/sample
./signal_handler_hijack/injector --spawn \
  ./signal_handler_hijack/victim-process/seccomp_denied
```

The injector-side trace shows two attach, modification, detach, and signal
cycles for the successful case. A system-wide observer also sees target-side
`rt_sigaction`: first selecting the existing redirected callback, then
restoring the original action. The negative victim returns `EACCES` before the
action changes, after which `SIGUSR2` reaches the original callback.

Observe cooperative seccomp notification mediation:

```bash
strace -f -e trace=seccomp,sendmsg,recvmsg,ioctl,memfd_create,openat,close \
  ./seccomp_notify_fd/supervisor --mode inject \
  --library ./seccomp_notify_fd/demo_lib.so \
  --spawn ./seccomp_notify_fd/victim-process/sample
strace -f -e trace=seccomp,sendmsg,recvmsg,ioctl,memfd_create,openat,close \
  ./seccomp_notify_fd/supervisor --mode deny \
  --library ./seccomp_notify_fd/demo_lib.so \
  --spawn ./seccomp_notify_fd/victim-process/sample
```

Unlike the ptrace labs, `strace -f` does not compete with a tracer owned by the
example. Correlate listener creation, its `SCM_RIGHTS` transfer, notification
receipt, ID validation, and either `SECCOMP_IOCTL_NOTIF_ADDFD` or a response
carrying `EACCES`. In inject mode, follow the returned target descriptor into
`/proc/self/fd/<fd>`, loader activity, and a `memfd:seccomp-notify-demo
(deleted)` mapping. Some `strace` versions display the seccomp ioctls only as
decoded or numeric `ioctl` requests.

## Audit example

The following host-wide audit rule requires administrative access. Review it
before use and remove it after the lab:

```bash
sudo auditctl -a always,exit -F arch=b64 \
  -S ptrace -S process_vm_writev -k process-injection-lab
sudo ausearch -k process-injection-lab
sudo auditctl -d always,exit -F arch=b64 \
  -S ptrace -S process_vm_writev -k process-injection-lab
```

Use the correct audit architecture on non-x86_64 systems. Production analytics
should be deployed through the host's normal audit-policy management rather
than ad hoc commands.

## Expected observables

| Primitive | High-signal behavior | Common legitimate sources |
| --- | --- | --- |
| ptrace | Attach followed by memory/register modification requests | GDB, debuggers, profilers, crash handlers |
| restored ptrace execution | Writes and continuation followed by `SIGTRAP`, reverse writes, verification reads, and detach | Debuggers, hot patchers, live instrumentation |
| executable code-cave reuse | Ptrace writes into an established file-backed RX mapping, live-versus-backing byte divergence, RIP redirect, trap, and restoration | Debuggers, hot patchers, live instrumentation |
| thread-group hijack | One tracer seizes every TID but modifies registers for one selected worker | Multi-thread debuggers, profilers, checkpoint tools |
| VDSO replacement | Ptrace write lands in `[vdso]` and is followed by execution at the modified function | Specialized debuggers and instrumentation |
| `/proc/<pid>/mem` | One process opens and writes another PID's `mem` file | Debuggers, diagnostics, specialized checkpoint tools |
| exec-time entry stomp | Trace-before-exec followed by writes at initial RIP and immediate changed behavior | Debuggers, instrumentation, test harnesses |
| `process_vm_writev` | Source and target PIDs differ and the target is not an expected child/tool relationship | MPI/message-passing software, debuggers, compatibility layers |
| GOT redirection | Remote write lands in a relocation slot and a later indirect call reaches an unusual executable address | Profilers, hot patching, compatibility and instrumentation tools |
| saved return-address redirection | Remote write lands on a writable stack and a later `ret` reaches an unusual executable address | Debuggers, checkpoint/restore tools, specialized instrumentation |
| `.fini_array` redirection | Remote write lands in a termination-function array and changed execution occurs during orderly exit | Test harnesses, instrumentation, unusual hot-patching systems |
| Anonymous RW-to-RX staging | Cross-process write into a new RW page, executable permission transition, first execution, trap, and removal | JIT runtimes, debuggers, hot patchers, language runtimes |
| Signal-action redirection | Ptrace-arranged `rt_sigaction`, detach, signal delivery to a changed handler, reattach, and restoration | Debuggers, checkpoint/restore tools, language runtimes, application signal management |
| `memfd` plus `dlopen` | Writes to a memfd followed by `/proc/self/fd` access and an executable memory-backed ELF mapping | JIT runtimes, sandboxing, package systems, temporary executable artifacts |
| Pidfd descriptor staging | `pidfd_open` and `pidfd_getfd` obtain a target descriptor before content is written and loaded | Checkpoint tools, service managers, diagnostics, container tooling |
| Seccomp notification add-fd | Listener transfer, filtered syscall, notification validation, add-fd response, and target use of the returned descriptor | Container runtimes, sandbox brokers, compatibility layers, privileged helper processes |
| remote `dlopen` | ptrace activity followed by a new file-backed or memfd-backed shared-object mapping | Debuggers, live instrumentation, observability agents |
| GDB inferior loader call | GDB controls a child, creates an inferior call frame, invokes a target loader wrapper, and may produce a new object mapping | Interactive debugging, automated test harnesses, diagnostics, live investigation |
| `LD_PRELOAD` | Loader variable plus an unusual early library mapping | Profilers, sanitizers, compatibility shims, test harnesses |
| `LD_AUDIT` | Loader audit variable, audit namespace mappings, and early audit callbacks | Linker diagnostics, tracing, profiling, and test tools |

## Mitigation experiments

- Run the manual `process_vm_writev` mode from an unrelated process under Yama
  mode 1 and confirm that the kernel normally returns `EPERM`.
- Compare the successful marker victim with the automated non-dumpable victim
  and record the denial, errno, and unchanged target state.
- Compare same-UID, different-UID, container PID namespace, and user namespace
  cases in disposable environments.
- Compare `got_partial` and `got_full`; verify the destination mapping
  permissions and record the successful redirect versus asserted `EFAULT`.
- Compare the no-RELRO and Full RELRO `.fini_array` victims; record the delayed
  exit trigger as well as the successful write versus asserted `EFAULT`.
- Compare all four `remote_memfd_dlopen` modes and record the differences in
  file, descriptor, module-load, ptrace, and memory-map telemetry.
- Compare the reversible code-cave case with anonymous RW-to-RX staging. Record
  whether a mapping or permission event exists, where the bytes differ from
  backing storage, and which state is restored.
- Compare the successful and seccomp-denied anonymous mapping cases. Record the
  RW allocation, attempted permission change, errno, marker state, and removal.
- Compare the successful and seccomp-denied signal-action cases. Record the
  handler address, preserved restorer and mask, delivered signal, and restored
  action.
- Compare the seccomp notification inject and deny modes. Record the supervisor
  identity, listener transfer, request ID, response type, returned descriptor
  or errno, and whether loader activity follows.
- Compare direct ptrace loading with the GDB success and denial cases. Record
  debugger ancestry, batch versus interactive use, called function, library
  path, target policy result, and mapping outcome.

Do not automatically weaken Yama, SELinux, AppArmor, or container isolation in
test scripts. A blocked lab is useful evidence, not a setup failure.

For examples of how to distinguish confirmed incidents from PoCs and analytic
coverage, see [Observed Use, Reporting, and Process Hollowing](field-reporting.md).
