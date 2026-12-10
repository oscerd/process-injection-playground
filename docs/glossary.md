# Glossary

## Access primitive

The kernel interface and policy decision that let one process inspect or modify
another. Credentials, dumpability, capabilities, Yama, and other Linux Security
Modules participate in the decision.

## Controlled launch

A process start where the experiment controls arguments, environment variables,
file descriptors, or loader configuration. `LD_PRELOAD` and `LD_AUDIT` are
controlled-launch mechanisms.

## Code cave

An unused or deliberately reserved byte range inside an executable mapping.
Reusing it avoids allocating a new executable mapping, but cross-process
writes, changed control flow, and divergence from the backing file remain
observable. This repository uses only an explicit range in a controlled child.

## Execution trigger

The event that transfers control to a selected address. Examples include a
changed instruction pointer, a replaced return address, an indirect call through
a modified function pointer, or a temporary stub that calls `dlopen`.

## Function interposition

Providing a symbol definition that is selected before another implementation by
the dynamic linker's lookup rules. Interposition is not synonymous with remote
process injection.

## Injection

Executing selected code in the address space of a separate live process. A
remote write alone is incomplete unless the desired behavior is data-only or a
separate execution trigger consumes the changed data.

## Inferior call

A debugger-directed call to a function in the program being debugged, which
GDB calls the inferior. The debugger temporarily manages target registers,
stack state, and execution. This is a legitimate debugging feature whose
security meaning depends on authorization, target, function, and outcome.

## Memory-backed object

An object stored in an anonymous or temporary memory file, such as a memfd,
rather than a persistent pathname. Memory-backed does not mean invisible: file
descriptors, mappings, and memory contents remain observable.

## Pidfd

A file descriptor that refers to a process without relying only on a numeric PID.
`pidfd_getfd` can duplicate one of the referenced process's descriptors after a
ptrace access-mode check. The duplicate shares the same open file description.

## Ptrace access-mode check

A kernel authorization check reused by ptrace and other cross-process
interfaces, including `/proc/<pid>/mem` and `process_vm_writev`. A technique can
avoid calling the `ptrace` syscall while still being governed by ptrace policy.

## Recovery

Restoring overwritten bytes, registers, signal state, and thread execution after
a demonstration. Reliable recovery is separate from successful execution.

## Reflective loading

Loading code into the current process from memory or an anonymous object instead
of using a normal persistent module path. It differs from remote-process
injection because no separate process must be modified.

## Remote write

Copying bytes into another process's address space. This may target ordinary
data, a control-flow value, or executable instructions.

## Signal disposition

The kernel-managed action associated with a signal, such as default handling,
ignoring it, or invoking a userspace handler. Changing a disposition can alter
future control flow without changing a pointer in an ordinary userspace VMA.

## Seccomp user notification

A seccomp filter action that pauses a selected syscall and reports it through a
listener file descriptor. A supervisor can return a value or error and, for
appropriate requests, install a file descriptor in the target. It is delegated
syscall mediation, not automatically a sandbox or arbitrary-process access.

## Staging

Placing data or code where a later execution mechanism can consume it. Staging
and execution can use different primitives.

## W^X

A memory-permission policy under which a mapping is not writable and executable
at the same time. W^X and a policy that forbids later RW-to-RX transitions are
related but distinct controls.

## Tracee and tracer

Ptrace terminology for the controlled thread and the process controlling it.
Linux ptrace attachment is per thread, even when tools present a process-level
interface.
