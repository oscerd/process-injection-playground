# Memory and Object Staging Surfaces

Process-injection descriptions often jump directly from "write" to "execute."
The storage location, permission transition, backing object, and lifetime of the
staged material are separate properties with different observables and controls.

## Repository comparison

| Surface | Backing | How content arrives | Permission lifecycle | Execution trigger | Cleanup or retained state |
| --- | --- | --- | --- | --- | --- |
| Existing executable bytes | Main executable, VDSO, or dedicated code slot | Ptrace or procfs overwrite | Already executable | Register redirect or direct function call | Depends on lab; restoration-oriented cases replace original bytes |
| Published executable cave | NOP-filled range in the main executable's RX mapping | Ptrace temporarily replaces bytes that initially match the backing ELF | Already executable; no new mapping or permission transition | RIP redirect to a benign stub | Bytes, marker, and registers are restored; mapping again matches the backing ELF |
| Writable control-flow data | Data, GOT, stack, or `.fini_array` | `process_vm_writev` | Remains non-executable | Indirect call, `ret`, or normal exit | Pointer value is consumed or target exits |
| File-backed shared object | Named filesystem object | Existing file plus remote `dlopen` | Loader maps ELF segments with final permissions | Constructor and loader return | Mapping remains loaded |
| Inherited memfd object | Anonymous file created before target launch | Parent writes before `exec` | Loader maps ELF segments | Remote `dlopen` | Mapping and inherited descriptor remain |
| Target memfd through procfs | Anonymous file created by a remote syscall | Injector opens `/proc/<pid>/fd/<fd>` | Loader maps ELF segments | Remote `dlopen` | Target descriptor is closed; mapping remains |
| Target memfd through pidfd | Anonymous file created by a remote syscall | `pidfd_open` and `pidfd_getfd`, followed by positioned writes | Loader maps ELF segments | Remote `dlopen` | Target descriptor is closed; mapping remains |
| Supervisor memfd through seccomp notification | Anonymous file created and populated by the supervisor | `SECCOMP_IOCTL_NOTIF_ADDFD` installs the descriptor during an opt-in syscall request | Loader maps ELF segments | Target accepts the returned descriptor and calls `dlopen` | Target closes the descriptor and `dlclose` removes the mapping |
| Anonymous page | Private anonymous `mmap` | Ptrace writes while the page is RW | RW, then RX through `mprotect` | RIP redirect to a benign stub | `munmap` removes the page and state is restored |

The local `memfd_dlopen` lab covers memory-backed loading without a second
process. It belongs in the staging comparison but is not remote-process
injection.

## W^X and permission transitions

W^X describes a policy that avoids memory being writable and executable at the
same time. It does not, by itself, imply that an RW mapping can never later
become RX. The `remote_mmap_exec` success case deliberately uses this sequence:

```text
mmap(RW) -> stage bytes -> mprotect(RX) -> execute -> munmap
```

The lab never requests RWX. Its paired seccomp victim rejects an `mprotect`
request containing `PROT_EXEC`, leaving the page RW and the marker unchanged.
This makes two separate facts observable: whether simultaneous W+X existed and
whether a writable-to-executable transition was allowed.

Useful telemetry includes the source and target identities, destination range,
old and new permissions, time between write and transition, first execution in
the range, and eventual removal or persistence of the mapping.

## Existing executable space

The `code_cave_exec` lab contrasts anonymous allocation with reuse of a range
that is already executable. It validates a purpose-built NOP-filled cave in the
victim's file-backed RX mapping, temporarily changes it through ptrace, and
then reconciles the live bytes with `/proc/<pid>/exe`. No `mmap`, `mprotect`, or
new loader mapping occurs.

Avoid treating the absence of a new executable mapping as the absence of
staging. Cross-process writes into an established executable VMA and temporary
differences from its backing file are separate observables. The lab uses a
published range instead of scanning unrelated binaries for incidental padding.

## Procfs and pidfd descriptor access

The target-created memfd cases end with the same loaded mapping but populate the
descriptor through different interfaces:

- Procfs mode opens `/proc/<pid>/fd/<fd>`.
- Pidfd mode obtains a stable process reference with `pidfd_open`, then
  duplicates the target descriptor with `pidfd_getfd`.

`pidfd_getfd` is governed by a ptrace attach-mode credential check. The returned
descriptor refers to the same open file description as the target descriptor,
so status flags and file offset are shared. The lab uses `pwrite` and asserts
that staging does not advance that shared offset.

Neither pidfd syscall writes target memory or transfers execution by itself.
They provide descriptor access used by the larger remote loader chain.

## Seccomp notification descriptor mediation

The `seccomp_notify_fd` target opts into a filter that delegates only
`memfd_create` to a parent-held listener. The parent does not populate target
memory or duplicate an existing target descriptor. It creates and fills its
own memfd, validates the pending notification, and asks the kernel to install
that open file description in the target while sending the synthetic syscall
result atomically.

This is a distinct lifecycle and trust relationship from procfs, pidfd, or
ptrace staging. Possession of the listener authorizes mediation only for the
filter and target that created it. The target later decides to interpret the
returned integer as a descriptor and load it.

## Questions for every new staging lab

1. Who creates the storage and at what lifecycle point?
2. Is it named, anonymous, file-backed, or private anonymous memory?
3. Which process writes the content and through which interface?
4. Are write and execute permissions simultaneous or sequential?
5. What event first transfers execution into the staged content?
6. Which bytes, mappings, descriptors, and registers remain afterward?
7. Which policy denial is asserted without weakening the host?

## Primary references

- [`mmap(2)`](https://man7.org/linux/man-pages/man2/mmap.2.html)
- [`mprotect(2)`](https://man7.org/linux/man-pages/man2/mprotect.2.html)
- [`memfd_create(2)`](https://man7.org/linux/man-pages/man2/memfd_create.2.html)
- [`pidfd_open(2)`](https://man7.org/linux/man-pages/man2/pidfd_open.2.html)
- [`pidfd_getfd(2)`](https://man7.org/linux/man-pages/man2/pidfd_getfd.2.html)
- [`seccomp_unotify(2)`](https://man7.org/linux/man-pages/man2/seccomp_unotify.2.html)
- [Linux seccomp filter documentation](https://docs.kernel.org/userspace-api/seccomp_filter.html)
