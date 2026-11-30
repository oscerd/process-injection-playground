# Memory and Object Staging Surfaces

Process-injection descriptions often jump directly from "write" to "execute."
The storage location, permission transition, backing object, and lifetime of the
staged material are separate properties with different observables and controls.

## Repository comparison

| Surface | Backing | How content arrives | Permission lifecycle | Execution trigger | Cleanup or retained state |
| --- | --- | --- | --- | --- | --- |
| Existing executable bytes | Main executable, VDSO, or dedicated code slot | Ptrace or procfs overwrite | Already executable | Register redirect or direct function call | Depends on lab; restoration-oriented cases replace original bytes |
| Writable control-flow data | Data, GOT, stack, or `.fini_array` | `process_vm_writev` | Remains non-executable | Indirect call, `ret`, or normal exit | Pointer value is consumed or target exits |
| File-backed shared object | Named filesystem object | Existing file plus remote `dlopen` | Loader maps ELF segments with final permissions | Constructor and loader return | Mapping remains loaded |
| Inherited memfd object | Anonymous file created before target launch | Parent writes before `exec` | Loader maps ELF segments | Remote `dlopen` | Mapping and inherited descriptor remain |
| Target memfd through procfs | Anonymous file created by a remote syscall | Injector opens `/proc/<pid>/fd/<fd>` | Loader maps ELF segments | Remote `dlopen` | Target descriptor is closed; mapping remains |
| Target memfd through pidfd | Anonymous file created by a remote syscall | `pidfd_open` and `pidfd_getfd`, followed by positioned writes | Loader maps ELF segments | Remote `dlopen` | Target descriptor is closed; mapping remains |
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
- [Linux seccomp filter documentation](https://docs.kernel.org/userspace-api/seccomp_filter.html)
