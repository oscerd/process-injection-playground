# Mitigation Matrix

No single control blocks every example because the repository covers different
lifecycles and primitives. Use this matrix to choose negative tests and to avoid
overstating what a mitigation protects.

| Control | Ptrace operations | `/proc/<pid>/mem` | `process_vm_writev` | Loader environment | Staging and loading | Main trade-off |
| --- | --- | --- | --- | --- | --- | --- |
| Credentials and dumpability | Strong effect | Strong effect | Strong effect | Little direct effect | Remote staging is affected; self-load is not | Restricts debugging and crash collection |
| Yama `ptrace_scope` | Strong effect | Strong effect through ptrace access checks | Strong effect through ptrace access checks | None | Affects remote ptrace and `pidfd_getfd`; not self-load | Higher modes limit developer and support workflows |
| `CAP_SYS_PTRACE` management | Controls privileged override | Controls privileged override | Controls privileged override | None | Can affect remote access but not ordinary self-load | Broad capability should be tightly scoped |
| SELinux or AppArmor | Can restrict | Can restrict procfs access | Can restrict | Can restrict loader/module access | Can restrict executable mappings, procfs, pidfds, and loading | Requires policy design and maintenance |
| PID and user namespaces | Narrows visible or reachable targets | Narrows procfs view | Narrows reachable targets | Mostly per-process | Narrows target and descriptor visibility | Isolation depends on namespace and mount configuration |
| Seccomp | Can deny ptrace requests | Can restrict required file syscalls | Can deny `process_vm_writev` | Applied after process startup in many designs | Can deny `memfd_create`, `mmap`, or permission changes | Filters must account for legitimate tooling |
| `PR_SET_DUMPABLE=0` | Blocks ordinary attach | Restricts procfs memory access | Blocks ordinary remote access | None | None for self-load | Impacts diagnostics and core dumps |
| Secure-execution mode | None | None | None | Strips or restricts variables such as `LD_PRELOAD` and `LD_AUDIT` | None for explicit self-load | Primarily applies to privileged execution transitions |
| Static linking | None | None | None | Removes normal dynamic-loader interposition | Prevents loading into a fully static target unless it embeds loader support | Larger binaries and reduced runtime flexibility |
| Full RELRO | Does not block arbitrary ptrace writes | Does not necessarily block procfs writes | Blocks writes that respect mapping permissions | None | None | Protects designated relocated data, commonly including GOT and init/fini arrays, but not all control-flow data |
| NX and W^X | Complicates direct code execution | Complicates direct code execution | Prevents execution from non-executable data pages | Loader maps executable segments normally | W^X avoids simultaneous write and execute but may allow RW-to-RX transitions | Does not stop reuse of already-executable code |

## Detection remains necessary

Preventive controls often preserve exceptions for debuggers, observability
agents, crash handlers, JIT runtimes, and compatibility tools. Detection should
therefore correlate:

- source and target process identities;
- ancestry and expected debugging relationships;
- ptrace request types;
- remote write addresses and mapping permissions;
- new executable or shared-object mappings;
- loader environment variables;
- behavior that follows the memory or control-flow change.

The non-dumpable victim asserts an access-policy denial. The Full RELRO victim
asserts a mapping-permission failure after access is granted. The remote mmap
seccomp victim asserts denial of an executable permission transition after RW
allocation and staging. Future labs should add namespace and LSM denials.

The controlled `proc_mem` lab also shows why mapping permissions and access
authorization must be reported separately: the parent may be authorized to open
the memory file and still override a read-only target mapping, depending on the
kernel's procfs memory force policy.

The remote memfd comparison composes controls from two columns. Ptrace policy
governs the remote call, while seccomp or an LSM can separately affect memfd
creation, descriptor access, and executable mappings. Inherited mode creates
the memfd in the parent before launch. The target-created modes exercise
`memfd_create` and `close` inside the stopped child and stage bytes through
either `/proc/<pid>/fd/<fd>` or `pidfd_getfd`. The latter is independently
subject to a ptrace access-mode check.

The remote mmap pair separates W^X from transition policy. The success case is
never writable and executable simultaneously, but it is allowed to move from
RW to RX. The seccomp case rejects `mprotect(PROT_EXEC)` with `EACCES`, after
which the injector verifies RW permissions, removes the page, and restores the
child.

The code-cave pair shows the limit of policies focused only on new executable
mappings or RW-to-RX transitions. Ptrace can modify an established RX mapping
after its ordinary access check succeeds. Dumpability blocks the paired victim
before the write, while backing-file comparison and ptrace telemetry expose the
successful case. The injector restores the live bytes, so a later snapshot
alone is insufficient.

The signal-handler pair demonstrates syscall-specific filtering without
blocking ptrace itself. One victim permits a remote `rt_sigaction`, while the
other returns `EACCES`; the injector then proves that ordinary signal delivery
still selects the original callback.

The seccomp notification lab shows that `SECCOMP_RET_USER_NOTIF` delegates a
decision rather than denying the syscall by itself. The security boundary must
include who can receive or inherit the listener, which syscalls and arguments
the filter exposes, how notification IDs are validated, and which descriptors
the supervisor may install. The paired denial mode proves that the same broker
can return an exact policy error without adding a descriptor. The lab never
uses the inherently race-prone `SECCOMP_USER_NOTIF_FLAG_CONTINUE` path.

The GDB pair separates debugger authorization from target-side loader policy.
GDB can create and control the inferior in both cases, but the second target's
seccomp filter prevents `dlopen` from opening the object. This narrow teaching
filter is not a general production policy: denying every `openat` after the
breakpoint can disrupt legitimate runtime file access. Real policy should be
designed around the application's required syscall and module-loading model.

The `.fini_array` pair extends the Full RELRO experiment beyond a GOT jump slot.
The same `process_vm_writev` primitive succeeds against the no-RELRO entry and
returns `EFAULT` against the Full RELRO entry, while normal process termination
provides the delayed execution trigger.

Thread-group tracing shows that ptrace authorization is checked per tracee and
that reliable policy and telemetry must retain TIDs, not only process leaders.
The VDSO lab also demonstrates that an executable mapping can be changed
through ptrace even when its ordinary mapping permissions are read-execute.
