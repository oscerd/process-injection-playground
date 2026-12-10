# References

This list favors primary documentation and research that explains both the
mechanism and its defensive implications.

## Taxonomy and platform documentation

- [MITRE ATT&CK: Process Injection (T1055)](https://attack.mitre.org/techniques/T1055/)
- [MITRE ATT&CK: Ptrace System Calls (T1055.008)](https://attack.mitre.org/techniques/T1055/008/)
- [MITRE ATT&CK: Process Hollowing (T1055.012)](https://attack.mitre.org/techniques/T1055/012/)
- [MITRE ATT&CK: Proc Memory (T1055.009)](https://attack.mitre.org/techniques/T1055/009/)
- [MITRE ATT&CK: VDSO Hijacking (T1055.014)](https://attack.mitre.org/techniques/T1055/014/)
- [MITRE ATT&CK: Dynamic Linker Hijacking (T1574.006)](https://attack.mitre.org/techniques/T1574/006/)
- [MITRE ATT&CK: Reflective Code Loading (T1620)](https://attack.mitre.org/techniques/T1620/)
- [`ptrace(2)`](https://man7.org/linux/man-pages/man2/ptrace.2.html)
- [`process_vm_readv(2)` and `process_vm_writev(2)`](https://man7.org/linux/man-pages/man2/process_vm_readv.2.html)
- [`PR_SET_DUMPABLE(2const)`](https://man7.org/linux/man-pages/man2/PR_SET_DUMPABLE.2const.html)
- [`/proc/<pid>/mem`](https://man7.org/linux/man-pages/man5/proc_pid_mem.5.html)
- [`memfd_create(2)`](https://man7.org/linux/man-pages/man2/memfd_create.2.html)
- [`mmap(2)`](https://man7.org/linux/man-pages/man2/mmap.2.html)
- [`mprotect(2)`](https://man7.org/linux/man-pages/man2/mprotect.2.html)
- [`pidfd_open(2)`](https://man7.org/linux/man-pages/man2/pidfd_open.2.html)
- [`pidfd_getfd(2)`](https://man7.org/linux/man-pages/man2/pidfd_getfd.2.html)
- [`sigaction(2)` and `rt_sigaction`](https://man7.org/linux/man-pages/man2/rt_sigaction.2.html)
- [`signal(7)`](https://man7.org/linux/man-pages/man7/signal.7.html)
- [Linux seccomp filter documentation](https://docs.kernel.org/userspace-api/seccomp_filter.html)
- [`seccomp_unotify(2)`](https://man7.org/linux/man-pages/man2/seccomp_unotify.2.html)
- [Linux kernel seccomp self-tests](https://github.com/torvalds/linux/blob/master/tools/testing/selftests/seccomp/seccomp_bpf.c)
- [`dlopen(3)`](https://man7.org/linux/man-pages/man3/dlopen.3.html)
- [GDB manual: calling program functions](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Calling.html)
- [GDB manual: process information](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Process-Information.html)
- [`rtld-audit(7)`](https://man7.org/linux/man-pages/man7/rtld-audit.7.html)
- [`ld.so(8)`](https://man7.org/linux/man-pages/man8/ld.so.8.html)
- [GNU C Library: Audit Module Loading](https://sourceware.org/glibc/manual/latest/html_node/Audit-Module-Loading.html)
- [GNU C Library: Audit API Callbacks](https://sourceware.org/glibc/manual/latest/html_node/Audit-API-Callbacks.html)
- [GNU C Library: Dynamic Linker Hardening](https://sourceware.org/glibc/manual/latest/html_node/Dynamic-Linker-Hardening.html)
- [GNU linker options, including RELRO controls](https://sourceware.org/binutils/docs/ld/Options.html)
- [System V ABI: ELF Object File Format](https://gabi.xinuos.com/elf.pdf)
- [Yama Linux Security Module](https://www.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html)

For an ordered route through these materials and the matching repository labs,
see the [annotated reading guide](reading-guide.md).

## Technique research

- Ori David, [The Definitive Guide to Linux Process Injection](https://www.akamai.com/blog/security-research/the-definitive-guide-to-linux-process-injection), 2024.
- Akamai, [Linux-Process-Injection reference implementations](https://github.com/akamai/Linux-Process-Injection).
- Philippe Grégoire, [linux-prinj proof-of-concept series](https://github.com/antifob/linux-prinj).
- Philippe Grégoire, [Linux process hollowing example](https://github.com/antifob/linux-prinj/tree/main/04-hollowing).
- f0b, [Linux Process Injection series](https://blog.f0b.org/p/linux-process-injection-part2/), 2021.
- Rory McNamara, [Linux Based Inter-Process Code Injection Without Ptrace](https://www.levelblue.com/blogs/spiderlabs-blog/linux-based-inter-process-code-injection-without-ptrace-2/), 2017.
- rb, [Pure In-Memory (Shell)Code Injection in Linux Userland](https://deepsec.net/docs/Slides/2018/Pure_In-Memory_%28Shell%29Code_Injection_in_Linux_Userland_reenz0h.pdf), DeepSec 2018.
- Aseem Jakhar, [Jugaad: Run-time Thread Injection](https://magazine.hitb.org/wp-content/uploads/2021/05/HITB-Ezine-Issue-006.pdf), HITB Magazine / DEF CON 19.
- Julien Tinnes and Tavis Ormandy, [Playing with ptrace for fun and profit](https://repository.root-me.org/Reverse%20Engineering/x86/Unix/FR%20-%20SSTIC%2006%20-%20Playing%20with%20ptrace.pdf), SSTIC 2006.
- gaffe23, [linux-inject remote shared-object loader](https://github.com/gaffe23/linux-inject).
- David Buchanan, [dlinject](https://github.com/DavidBuchanan314/dlinject).
- Bishop Fox, [Tampering with Processes Using procfs](https://assets.bishopfox.com/prod-1437/Documents/Guides/2022-Q3-ToolTechGuide-Asminject-FINAL.pdf), 2022.
- Jary, [Detecting Shared Object Injection](https://virusbulletin.com/uploads/pdf/conference/vb2024/papers/Detecting-Shared-Object-injection.pdf), Virus Bulletin 2024.
- Kyle Avery, [Linux Process Injection via Seccomp Notify](https://www.outflank.nl/blog/2025/12/09/seccomp-notify-injection/), 2025.

## Detection and validation

- [Atomic Red Team T1055.009: Proc Memory](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1055.009/T1055.009.md)
- [Red Canary: Process Injection](https://redcanary.com/threat-detection-report/techniques/process-injection/)
- [Elastic: Linux Process Hooking via GDB](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/linux/credential_access_gdb_process_hooking)
- [Elastic Global Threat Report 2025](https://www.elastic.co/pdf/elastic-global-threat-report-2025)
- [Elastic: Declawing PUMAKIT](https://security-labs.elastic.co/security-labs/declawing-pumakit)
- [Intezer: OrBit](https://research.intezer.com/blog/2022/07/orbit-new-undetected-linux-threat/)
- [Intezer: OrBit Returns](https://intezer.com/blog/orbit-returns)
- [ESET: FontOnLake](https://www.welivesecurity.com/2021/10/07/fontonlake-previously-unknown-malware-family-targeting-linux/)

## How to extend this list

For each new resource, record its year, platform, lifecycle (launch or live
process), write primitive, execution trigger, supported architecture, companion
code, and whether it includes detection or mitigation guidance. Avoid lists of
links with no explanation of what each source contributes.
