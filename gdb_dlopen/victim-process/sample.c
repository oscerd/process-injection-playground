#include <dlfcn.h>
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#if !defined(__x86_64__)
#error "The GDB dlopen lab currently supports x86_64 only"
#endif

static volatile int observed_result;
static void *loaded_handle;

__attribute__((noinline, used)) void gdb_demo_breakpoint(void) {
    __asm__ volatile("" ::: "memory");
}

#ifdef BLOCK_OPENAT
static int install_openat_denial(void) {
    struct sock_filter instructions[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_openat, 0, 1),
        BPF_STMT(BPF_RET | BPF_K,
                 SECCOMP_RET_ERRNO | (EACCES & SECCOMP_RET_DATA)),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = {
        .len = (unsigned short)(sizeof(instructions) / sizeof(instructions[0])),
        .filter = instructions,
    };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return -1;
    }
    return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program);
}
#endif

__attribute__((noinline, used)) int gdb_demo_load(void) {
    const char *path = getenv("GDB_DEMO_LIBRARY");
    if (path == NULL || *path == '\0') {
        observed_result = -2;
        return observed_result;
    }

    dlerror();
    loaded_handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (loaded_handle == NULL) {
        const char *message = dlerror();
        fprintf(stderr, "[VICTIM] dlopen rejected: %s\n",
                message == NULL ? "unknown loader error" : message);
        observed_result = -1;
        return observed_result;
    }

    dlerror();
    void *symbol = dlsym(loaded_handle, "demo_entry");
    const char *symbol_error = dlerror();
    if (symbol_error != NULL || symbol == NULL) {
        fprintf(stderr, "[VICTIM] dlsym failed: %s\n",
                symbol_error == NULL ? "symbol not found" : symbol_error);
        observed_result = -3;
        return observed_result;
    }

    int (*entry)(void) = NULL;
    _Static_assert(sizeof(entry) == sizeof(symbol),
                   "This lab requires pointer-sized function symbols");
    memcpy(&entry, &symbol, sizeof(entry));
    observed_result = entry();
    return observed_result;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);

#ifdef BLOCK_OPENAT
    if (install_openat_denial() != 0) {
        int filter_error = errno;
        fprintf(stderr, "seccomp filter: %s\n", strerror(filter_error));
        return filter_error == ENOSYS || filter_error == EINVAL ||
                       filter_error == EACCES
                   ? 77
                   : EXIT_FAILURE;
    }
#endif

    printf("[VICTIM] PID %d is ready for the controlled GDB call\n", getpid());
    gdb_demo_breakpoint();

#ifdef BLOCK_OPENAT
    if (observed_result != -1 || loaded_handle != NULL) {
        fprintf(stderr, "[VICTIM] Expected the loader open to be denied\n");
        return EXIT_FAILURE;
    }
    puts("[VICTIM] Confirmed that seccomp blocked the shared-object load");
#else
    if (observed_result != 42 || loaded_handle == NULL) {
        fprintf(stderr, "[VICTIM] GDB did not complete the benign load\n");
        return EXIT_FAILURE;
    }
    if (dlclose(loaded_handle) != 0) {
        fprintf(stderr, "dlclose: %s\n", dlerror());
        return EXIT_FAILURE;
    }
    puts("[VICTIM] Confirmed the benign library result and unloaded it");
#endif
    return EXIT_SUCCESS;
}
