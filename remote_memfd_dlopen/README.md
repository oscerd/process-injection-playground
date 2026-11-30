# Remote `memfd` and `dlopen` Comparison

This controlled x86_64 lab compares four remote `dlopen` calls against the same
purpose-built child:

- an ordinary absolute path to an on-disk shared object;
- `/proc/self/fd/<fd>` for a shared object held in an inherited `memfd`;
- `/proc/self/fd/<fd>` after a reversible remote `memfd_create` syscall creates
  the descriptor inside the target and procfs is used to populate it;
- the same target-created descriptor populated through `pidfd_getfd` instead of
  opening `/proc/<pid>/fd/<fd>`.

Inherited mode creates and populates the `memfd` before spawning the child.
The two target-created modes execute a minimal syscall stub in the stopped
child, populate the new object through either procfs or a pidfd duplicate, call
`dlopen`, and close the descriptor in the child. Every mode starts from the
same benign shared object on disk; none is a reflective ELF loader.

## What the lab proves

For every mode, the injector:

1. spawns the included victim and receives addresses for dedicated patch,
   pathname, and stack regions;
2. attaches with ptrace and saves registers plus every temporary region;
3. resolves the target's `dlopen` address from the matching loader mapping;
4. writes a short `dlopen(path, RTLD_NOW | RTLD_LOCAL)` call stub;
5. uses a dedicated 64 KiB stack instead of the victim's active stack;
6. regains control through `INT3` and verifies the resulting library mapping;
7. restores the patch bytes, pathname storage, dedicated stack, and registers;
8. detaches and confirms that the victim still responds to a signal and exits
   normally.

The target-created modes also regain control after `memfd_create`, validate its
return value, stage the object through the selected descriptor-access method,
and execute a remote `close` after `dlopen` has retained the mapping. The pidfd
case uses positioned writes because `pidfd_getfd` duplicates the same open file
description and therefore shares its file offset. The full pathname scratch
region is restored, including the temporary memfd name.

The benign shared-object constructor writes one byte to a test pipe. It does
not start a shell, open a network connection, or target an external process.

## Build and run

```bash
make
make test
```

Run the modes individually:

```bash
./inject --mode disk --library ./demo_lib.so \
  --spawn ./victim-process/sample
./inject --mode memfd --library ./demo_lib.so \
  --spawn ./victim-process/sample
./inject --mode target-memfd --library ./demo_lib.so \
  --spawn ./victim-process/sample
./inject --mode target-pidfd --library ./demo_lib.so \
  --spawn ./victim-process/sample
```

A ptrace, `memfd_create`, `pidfd_open`, or `pidfd_getfd` policy denial returns
status 77 so the repository test can report a skip without changing host
security settings.

## Comparison

| Property | Disk | Inherited memfd | Target plus procfs | Target plus pidfd |
| --- | --- | --- | --- | --- |
| Path passed to `dlopen` | Absolute path | `/proc/self/fd/<fd>` | `/proc/self/fd/<fd>` | `/proc/self/fd/<fd>` |
| Descriptor origin | None | Parent, before `exec` | Remote syscall | Remote syscall |
| Object staging | Named file | Parent writes before launch | Open `/proc/<pid>/fd/<fd>` | `pidfd_open` plus `pidfd_getfd` |
| Mapping text | Shared-object path | `memfd:remote-dlopen-demo (deleted)` | `memfd:remote-dlopen-demo (deleted)` | `memfd:remote-dlopen-demo (deleted)` |
| Extra remote calls | None | None | `memfd_create`, then `close` | `memfd_create`, then `close` |
| Restored state | Patch, path, stack, registers | Patch, path, stack, registers | Patch, path, stack, registers | Patch, path, stack, registers |
| Retained state | Loaded object | Object and inherited descriptor | Loaded object only | Loaded object only |

The source shared object begins on disk in all automated cases. The three memfd
modes copy those bytes into an anonymous file at different lifecycle points or
through different descriptor-access interfaces.

## Detection notes

Correlate the ptrace attach, memory and register writes, `INT3` stop, and detach
with the new shared-object mapping. The memfd modes additionally expose a memfd
creation and a mapping whose pathname contains `memfd:` and `(deleted)`.
Both target-created modes place `memfd_create` and `close` inside the tracee.
One opens `/proc/<pid>/fd/<fd>` from the injector; the other calls
`pidfd_open` and `pidfd_getfd`. This produces distinct source-target sequences
despite an identical final mapping.
Debugger, hot-patching, observability, and test tooling can produce similar
ptrace and loader activity, so ancestry and target identity remain important.

## Assumptions and limitations

- x86_64 System V calling convention;
- injector and victim use a compatible glibc layout;
- a single-threaded, repository-owned victim;
- procfs or pidfd access to the controlled child's descriptor, depending on
  target-created mode;
- seccomp or LSM policy may independently deny ptrace, `memfd_create`, or
  descriptor staging;
- the loaded object remains mapped after temporary injection state is restored.

## References

- [`memfd_create(2)`](https://man7.org/linux/man-pages/man2/memfd_create.2.html)
- [`pidfd_open(2)`](https://man7.org/linux/man-pages/man2/pidfd_open.2.html)
- [`pidfd_getfd(2)`](https://man7.org/linux/man-pages/man2/pidfd_getfd.2.html)
- [`dlopen(3)`](https://man7.org/linux/man-pages/man3/dlopen.3.html)
- [`ptrace(2)`](https://man7.org/linux/man-pages/man2/ptrace.2.html)
- [dlinject restoration-oriented loader](https://github.com/DavidBuchanan314/dlinject)
- [Detecting Shared Object Injection](https://virusbulletin.com/uploads/pdf/conference/vb2024/papers/Detecting-Shared-Object-injection.pdf)
