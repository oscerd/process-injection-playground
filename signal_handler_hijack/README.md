# Reversible Signal-Handler Redirection

This controlled x86_64 lab treats the kernel-managed signal disposition as a
control-flow surface. The injector uses a temporary ptrace syscall stub to:

1. query the child's existing `SIGUSR2` action with `rt_sigaction`;
2. preserve its flags, restorer, and mask while selecting another benign
   callback already compiled into the victim;
3. detach and deliver `SIGUSR2`, which runs the redirected callback;
4. reattach, restore the complete original kernel action, and verify it;
5. detach and deliver `SIGUSR2` again, which runs the original callback.

Every temporary patch byte, scratch byte, and register is restored around both
attachments. The victim reports markers only after each handler has returned,
so the second attachment does not race a live signal frame.

No executable bytes are injected. The execution trigger is ordinary signal
delivery, and the changed control-flow value is stored in kernel signal state
rather than a writable target mapping.

## Negative case

`victim-process/seccomp_denied` installs its original handlers and then adds a
seccomp filter that returns `EACCES` for `rt_sigaction`. The injector asserts
the denial, restores its temporary trace state, sends `SIGUSR2`, and confirms
that the original callback remains active.

## Build and test

```bash
make
make test
```

Expected output includes:

```text
[+] Installed redirected handler and restored temporary trace state
[+] SIGUSR2 selected the existing redirected callback
[+] Restored and verified the original kernel signal action
[+] SIGUSR2 selected the original callback again
[+] Seccomp rejected remote rt_sigaction with EACCES
[+] Original signal handler remained active
```

## Assumptions

- x86_64 Linux syscall ABI and kernel signal-action layout;
- a repository-owned, single-threaded child;
- a glibc-installed original action whose restorer is preserved verbatim;
- ptrace attach permission for the direct parent.

The raw `rt_sigaction` ABI uses an eight-byte kernel signal set on x86_64. This
is distinct from the larger userspace `sigset_t` exposed by glibc.

## Detection ideas

- Correlate ptrace register and memory changes with target-side
  `rt_sigaction`, detach, and prompt signal delivery.
- Record handler addresses before and after the syscall, including whether the
  selected address belongs to an expected executable mapping.
- Distinguish application-driven handler registration from a different process
  arranging the syscall through ptrace.
- Preserve the restoration sequence; a final snapshot alone shows only the
  original action.

## References

- [`sigaction(2)` and `rt_sigaction`](https://man7.org/linux/man-pages/man2/rt_sigaction.2.html)
- [`signal(7)`](https://man7.org/linux/man-pages/man7/signal.7.html)
- [`ptrace(2)`](https://man7.org/linux/man-pages/man2/ptrace.2.html)
- [Linux seccomp filter documentation](https://docs.kernel.org/userspace-api/seccomp_filter.html)
