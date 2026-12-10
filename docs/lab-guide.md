# Guided Lab Path

The examples are most useful when treated as small mechanisms that can be
combined, rather than as a list ordered by perceived stealth or complexity.

## Before starting

Collect the environment facts that affect the outcome:

```bash
uname -m
uname -r
cat /proc/sys/kernel/yama/ptrace_scope
grep -E '^(NoNewPrivs|Seccomp|CapEff):' /proc/self/status
```

Build and run the deterministic suite:

```bash
make clean all
make test
```

The automated tests only target child processes created by the test runner.
They do not lower Yama settings, grant capabilities, or modify host security
policy.

## Stage 1: Loader behavior

Start with mechanisms that act during a controlled process launch:

1. `ld_preload`: observe constructors and ordinary symbol interposition.
2. `ld_audit`: observe loader callbacks while preserving the original symbol
   binding.

Questions to answer:

- Which environment variable activates each mechanism?
- Which library namespace contains the module?
- Does the victim's behavior change?
- What changes under secure-execution mode or static linking?

## Stage 2: Cross-process access

Use the `process_vm_writev` victims in this order:

1. `sample`: write data without changing control flow.
2. `non_dumpable`: confirm that `PR_SET_DUMPABLE=0` blocks the same parent.
3. `function_pointer`: change a writable control-flow value without staging new
   executable bytes.
4. `got_partial`: parse the dynamic table and replace one writable jump slot.
5. `got_full`: repeat the exact target selection and assert that the read-only
   mapping rejects the write.
6. `stack_return`: replace a saved return address in a known live frame and
   compare the `ret` trigger with the earlier indirect-call triggers.
7. `fini_array_hijack`: replace one termination callback, trigger it through a
   normal exit, then compare the same slot under Full RELRO.

This separates access policy, remote writing, and execution redirection into
independently observable steps.

## Stage 3: Ptrace control

Run `ptrace_seize`, then `ptrace_traceme`, before the raw ptrace injector. The
pair demonstrates that:

- establishing a trace relationship does not itself require modifying state;
- `PTRACE_SEIZE` and `PTRACE_INTERRUPT` separate attachment from stopping;
- ptrace acts on individual threads, which matters for multi-threaded targets;
- detection should inspect request types and sequences.
- a child can opt into tracing, after which `PTRACE_SETREGS` can redirect RIP
  without staging new code.
- `PTRACE_POKEUSER` can produce the same final RIP and RSP values through
  separate architecture-specific user-area writes.

Run `ptrace_restore` next. It adds a temporary code stub and register redirect,
regains control through `INT3`, restores code, data, and registers, and proves
that the child resumes. Follow it with `code_cave_exec`, which applies the same
recovery discipline to a file-backed RX range and reconciles the restored
bytes with the backing ELF. Then run `thread_hijack`, which enumerates and
stops a complete thread group but changes only one selected worker. Then compare
both with the legacy `ptrace` example, which adds memory writes and register
changes without recovery.

## Stage 4: Other write and execution combinations

- Start with the controlled `proc_mem` pair. It demonstrates a write through a
  read-only mapping and then an access denial from `PR_SET_DUMPABLE=0`.
- The legacy `proc_mem` example writes through `/proc/<pid>/mem`, then redirects
  RIP with ptrace. It is manual and intentionally excluded from `make test`.
- `process_hollowing` stops a child immediately after `exec` and replaces its
  first instructions with a benign exit marker. Compare the precise term
  "entry-point stomping" with full image replacement.
- `vdso_hijack` replaces eight bytes in `__vdso_gettimeofday`, exercises the
  modified function, and restores the kernel-provided mapping. Compare that
  narrow surface with the broader T1055.014 chain described by ATT&CK.
- `remote_mmap_exec` creates anonymous RW memory, stages a benign marker,
  transitions the page to RX, executes it, removes the mapping, and restores
  the child. Run its seccomp victim to assert denial of `PROT_EXEC`.
- `code_cave_exec` instead reuses an existing executable range, observes its
  temporary divergence from the backing ELF, and asserts a non-dumpable denial.
  Compare this with allocation and permission-transition telemetry.
- `signal_handler_hijack` changes the kernel-managed `SIGUSR2` action to an
  existing callback, triggers it through normal signal delivery, then restores
  and exercises the original action. Its paired victim denies `rt_sigaction`.
- `dlopen_inject` writes a temporary call stub, invokes `dlopen`, and restores
  the overwritten instruction bytes and registers.
- `gdb_dlopen` asks a standard debugger to create an inferior call into a
  purpose-built loader wrapper. Compare its successful object mapping with the
  seccomp target's denied `openat`, and distinguish tool identity from intent.

For each example, identify:

1. How target access is authorized.
2. Where bytes are written.
3. Which event transfers execution.
4. Which state is restored.
5. Which artifacts remain after the example finishes.

For `signal_handler_hijack`, distinguish the temporary userspace syscall stub
from the signal disposition retained by the kernel between attachments.

## Stage 5: Memory-backed loading

`memfd_dlopen` copies an ELF shared object into an anonymous file and loads it
inside the current process. Compare its memory maps and file activity with the
ordinary file-backed `dlopen` path.

Then run all four `remote_memfd_dlopen` modes. They use the same ptrace-driven
remote `dlopen` call for an ordinary path, an inherited memfd, and two memfds
created inside the stopped child. Compare the lifecycle of the anonymous
descriptors: inherited mode populates one before launch; the target-created
modes use either `/proc/<pid>/fd/<fd>` or `pidfd_getfd` before executing a
remote `close`.

Finish with `seccomp_notify_fd`. Unlike the ptrace-driven examples, its child
deliberately installs a `SECCOMP_RET_USER_NOTIF` filter and transfers the
listener to its parent. Compare `inject`, where the supervisor atomically adds
a populated memfd to the child, with `deny`, where it returns `EACCES`. Record
that the target itself consumes the returned descriptor and invokes `dlopen`.

Use the [staging-surface guide](staging-surfaces.md) to compare backing objects,
permission transitions, triggers, and retained artifacts across the mmap and
loader cases.

## Observe and deny

Where available, trace a non-ptrace lab with a narrow syscall filter:

```bash
strace -f -e trace=process_vm_writev \
  ./process_vm_writev/inject --spawn \
  ./process_vm_writev/victim-process/sample
```

For ptrace labs, trace the injector without `-f`, or use system-wide audit or
eBPF telemetry. Following the child with `strace -f` can establish a competing
ptrace relationship and prevent the lab injector from attaching. See the
[detection lab](detection-lab.md) for examples.

A useful lab includes both a successful mechanism and a denied case. Preserve
the denial as evidence. Do not turn off a security control merely to make every
example succeed.

## Suggested exercises

- Add a multi-threaded victim and record which thread IDs are traced.
- Add `PR_SET_DUMPABLE=0` to another victim and compare the error path.
- Compare PIE and non-PIE target addresses.
- Inspect Partial and Full RELRO binaries with `readelf`.
- Capture the code-cave range before staging, at the `INT3` stop, and after
  restoration, then compare each snapshot with the executable on disk.
- Capture `/proc/<pid>/maps` for all `remote_memfd_dlopen` modes and compare
  named and `memfd:` mappings, plus inherited versus closed descriptors.
- Compare procfs and pidfd staging while recording `openat`, `pidfd_open`, and
  `pidfd_getfd`; verify that the final memfd mapping is otherwise equivalent.
- Compare the seccomp notification lab's injected and denied responses. Record
  the listener transfer, notification ID, installed descriptor number, target
  loader access, and exact denial errno.
- Record the anonymous mapping before staging, after RW-to-RX transition, and
  after `munmap`; repeat with the seccomp denial victim.
- Inspect both `.fini_array` victims with `readelf -lW` and relate the
  `PT_GNU_RELRO` range to the successful write and `EFAULT` denial.
- Trace `thread_hijack` and count which ptrace requests target the leader, the
  selected worker, and the stopped sibling workers.
- Write a detector that distinguishes `PTRACE_SEIZE` observation from later
  memory or register modification.
- Compare the direct `dlopen_inject` sequence with `gdb_dlopen`. Record
  ancestry, ptrace requests, call-frame management, module mapping, and the
  target-side seccomp denial.
