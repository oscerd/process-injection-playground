# Remote `memfd` and `dlopen` Comparison

This controlled x86_64 lab compares three remote `dlopen` calls against the same
purpose-built child:

- an ordinary absolute path to an on-disk shared object;
- `/proc/self/fd/<fd>` for a shared object held in an inherited `memfd`;
- `/proc/self/fd/<fd>` after a reversible remote `memfd_create` syscall creates
  the descriptor inside the target.

Inherited mode creates and populates the `memfd` before spawning the child.
Target-created mode executes a minimal syscall stub in the stopped child,
populates the new object through `/proc/<pid>/fd/<fd>`, calls `dlopen`, and
closes the descriptor in the child. Both paths start from the same benign
shared object on disk; neither is a reflective ELF loader.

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

Target-created mode also regains control after `memfd_create`, validates its
return value, stages the object through the target's procfs descriptor link,
and executes a remote `close` after `dlopen` has retained the mapping. The full
pathname scratch region is restored, including the temporary memfd name.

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
```

A ptrace or `memfd_create` policy denial returns status 77 so the repository
test can report a skip without changing host security settings.

## Comparison

| Property | Disk mode | Inherited memfd | Target-created memfd |
| --- | --- | --- | --- |
| Path passed to target `dlopen` | Absolute filesystem path | `/proc/self/fd/<fd>` | `/proc/self/fd/<fd>` |
| Descriptor origin | Not applicable | Parent, before `exec` | Remote syscall in stopped target |
| Object staging | Existing named file | Parent writes before launch | Parent writes through `/proc/<pid>/fd/<fd>` |
| Expected mapping text | Shared-object pathname | `memfd:remote-dlopen-demo (deleted)` | `memfd:remote-dlopen-demo (deleted)` |
| Extra remote call | None | None | `memfd_create` before and `close` after `dlopen` |
| State restored | Patch, pathname, stack, registers | Patch, pathname, stack, registers | Patch, pathname, stack, registers |
| State intentionally retained | Loaded object | Loaded object and inherited descriptor | Loaded object; descriptor is closed |

The source shared object begins on disk in all automated cases. The two memfd
modes copy those bytes into an anonymous file at different lifecycle points.

## Detection notes

Correlate the ptrace attach, memory and register writes, `INT3` stop, and detach
with the new shared-object mapping. The memfd modes additionally expose a memfd
creation and a mapping whose pathname contains `memfd:` and `(deleted)`.
Target-created mode places `memfd_create` and `close` inside the tracee and
opens `/proc/<pid>/fd/<fd>` from the injector, producing a different
source-target sequence from inherited mode.
Debugger, hot-patching, observability, and test tooling can produce similar
ptrace and loader activity, so ancestry and target identity remain important.

## Assumptions and limitations

- x86_64 System V calling convention;
- injector and victim use a compatible glibc layout;
- a single-threaded, repository-owned victim;
- procfs access to the controlled child's descriptor for target-created mode;
- seccomp or LSM policy may independently deny ptrace, `memfd_create`, or
  procfs staging;
- the loaded object remains mapped after temporary injection state is restored.

## References

- [`memfd_create(2)`](https://man7.org/linux/man-pages/man2/memfd_create.2.html)
- [`dlopen(3)`](https://man7.org/linux/man-pages/man3/dlopen.3.html)
- [`ptrace(2)`](https://man7.org/linux/man-pages/man2/ptrace.2.html)
- [dlinject restoration-oriented loader](https://github.com/DavidBuchanan314/dlinject)
- [Detecting Shared Object Injection](https://virusbulletin.com/uploads/pdf/conference/vb2024/papers/Detecting-Shared-Object-injection.pdf)
