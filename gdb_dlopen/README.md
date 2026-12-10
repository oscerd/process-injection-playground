# Controlled GDB Shared-Object Loading

This x86_64 lab compares direct ptrace examples with a legitimate debugger
performing an inferior function call. GDB launches the repository-owned victim,
stops at a named breakpoint, calls the victim's `gdb_demo_load` function, and
then restores debugger-managed execution state before continuing the program.

The successful target uses `dlopen`, resolves the benign `demo_entry` symbol,
records its return value of 42, and later unloads the object normally. The
shared object's constructor prints a separate load marker.

The negative target installs a seccomp filter immediately before the named
breakpoint. The filter returns `EACCES` for `openat`, so the same GDB inferior
call reaches `dlopen` but cannot open the shared object. GDB asserts a `-1`
result and the victim independently confirms that no handle was retained.

## Build and test

```bash
make
make test
```

Run the cases separately:

```bash
make run
make deny
```

The Makefile reports a skip when GDB is not installed. The target is launched
under GDB, so the lab does not request an arbitrary PID and does not change
Yama or another host-wide security control.

## What this demonstrates

GDB is a legitimate administration and development tool, not a distinct
kernel injection primitive. Its inferior call machinery composes ptrace stops,
register and stack management, and execution of a function already present in
the target. That function then asks the runtime linker to load the object.

This makes the lab useful for comparing intent and context. Similar low-level
events can represent debugging, live diagnostics, or unauthorized activity.
Parentage, interactive or batch invocation, target identity, called function,
loaded path, and the behavior after detach all matter.

## Detection ideas

- Record GDB ancestry and command-line batch files alongside ptrace telemetry.
- Correlate the inferior call with a new shared-object mapping and constructor
  execution.
- Compare the success case with the filtered target's failed `openat` and
  absence of a new mapping.
- Do not label every GDB attach or inferior call as malicious without target
  and authorization context.

## Scope and safety

The lab has no attach-by-PID mode, shell payload, symbol lookup in unrelated
programs, or persistent target modification. It loads only the path supplied
by the local Makefile into a purpose-built child and uses a fixed marker
function.

Use it only in environments you own or have explicit permission to assess.

## References

- [GDB manual: calling program functions](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Calling.html)
- [GDB manual: process information](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Process-Information.html)
- [Elastic: Linux process hooking through GDB](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/linux/credential_access_gdb_process_hooking)
- [`dlopen(3)`](https://man7.org/linux/man-pages/man3/dlopen.3.html)
- [`ptrace(2)`](https://man7.org/linux/man-pages/man2/ptrace.2.html)
