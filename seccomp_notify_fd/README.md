# Seccomp User-Notification File-Descriptor Mediation

This controlled x86_64 lab demonstrates a process supervising one deliberately
filtered syscall in another process. The victim installs a seccomp filter with
`SECCOMP_FILTER_FLAG_NEW_LISTENER`, passes the listener to its parent with
`SCM_RIGHTS`, and issues a `memfd_create` request.

In `inject` mode, the supervisor:

1. copies the benign shared object into its own memfd;
2. receives and validates the notification PID, architecture, syscall number,
   flags, and live notification ID;
3. uses `SECCOMP_IOCTL_NOTIF_ADDFD` with `SECCOMP_ADDFD_FLAG_SEND` to install
   the memfd in the target and atomically return its descriptor number;
4. observes the victim load `/proc/self/fd/<fd>`, run the constructor, call the
   exported marker function, and exit normally.

In `deny` mode, the supervisor answers the same request with `EACCES`. The
victim asserts the exact error and exits without loading the object.

This is an intentionally cooperative syscall and descriptor-mediation lab. It
does not attach to an arbitrary process, modify target memory, continue an
untrusted syscall, or claim that seccomp user notification is itself a complete
sandbox. The target opts into the filter and explicitly treats the supervised
syscall result as a descriptor.

## Build and test

```bash
make
make test
```

Expected output includes:

```text
[+] Atomically installed memfd as target descriptor ...
[VICTIM] Loaded the supplied benign object and received marker 42
[+] Victim loaded and executed the supplied benign object
[+] Returned EACCES for the supervised memfd request
[+] Victim confirmed the supervised denial
```

The test returns status 77 when the kernel, headers, or an outer policy does not
provide the required notification or atomic add-fd operation. The atomic send
flag requires Linux 5.14 or later.

## Detection ideas

- Record seccomp listener creation, transfer through `SCM_RIGHTS`, notification
  receipt, and `SECCOMP_IOCTL_NOTIF_ADDFD`.
- Correlate the supervisor and target PIDs with the source and installed file
  descriptors.
- Observe the target's `/proc/self/fd` loader access and resulting
  `memfd:seccomp-notify-demo (deleted)` mapping.
- Distinguish an injected response from `SECCOMP_USER_NOTIF_FLAG_CONTINUE`; this
  lab never asks the kernel to continue the intercepted syscall.

## References

- [`seccomp_unotify(2)`](https://man7.org/linux/man-pages/man2/seccomp_unotify.2.html)
- [Linux seccomp user-notification documentation](https://docs.kernel.org/userspace-api/seccomp_filter.html)
- [Linux kernel seccomp self-tests](https://github.com/torvalds/linux/blob/master/tools/testing/selftests/seccomp/seccomp_bpf.c)
- [Linux Process Injection via Seccomp Notify](https://www.outflank.nl/blog/2025/12/09/seccomp-notify-injection/)
