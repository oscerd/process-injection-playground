#include "../demo_protocol.h"

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

extern const unsigned char code_cave_start[];
extern const unsigned char code_cave_end[];

static volatile uint64_t demo_marker;
static volatile sig_atomic_t running = 1;
static int status_fd = -1;

static int write_all(int fd, const void *buffer, size_t length) {
    const unsigned char *cursor = buffer;
    while (length > 0) {
        ssize_t written = write(fd, cursor, length);
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written <= 0) {
            return -1;
        }
        cursor += (size_t)written;
        length -= (size_t)written;
    }
    return 0;
}

static int parse_status_fd(void) {
    const char *text = getenv(CAVE_DEMO_STATUS_FD);
    if (text == NULL || *text == '\0') {
        return -1;
    }
    char *end = NULL;
    errno = 0;
    long value = strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || value < 0 ||
        value > INT32_MAX) {
        return -1;
    }
    return (int)value;
}

static void confirm_resume(int signal_number) {
    (void)signal_number;
    const unsigned char marker = 'R';
    ssize_t ignored = write(status_fd, &marker, sizeof(marker));
    (void)ignored;
    running = 0;
}

static int cave_is_pristine(void) {
    uintptr_t start = (uintptr_t)code_cave_start;
    uintptr_t end = (uintptr_t)code_cave_end;
    if (end < start || end - start != CAVE_DEMO_SIZE) {
        return 0;
    }
    for (size_t index = 0; index < CAVE_DEMO_SIZE; ++index) {
        if (code_cave_start[index] != 0x90U) {
            return 0;
        }
    }
    return 1;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    status_fd = parse_status_fd();
    if (status_fd < 0) {
        fprintf(stderr, "Run this victim through injector\n");
        return EXIT_FAILURE;
    }

#ifdef NON_DUMPABLE
    if (prctl(PR_SET_DUMPABLE, 0) != 0) {
        perror("PR_SET_DUMPABLE");
        return EXIT_FAILURE;
    }
#endif

    if (!cave_is_pristine()) {
        fprintf(stderr, "Executable cave does not contain its linked bytes\n");
        return EXIT_FAILURE;
    }

    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = confirm_resume;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGUSR1, &action, NULL) != 0) {
        perror("sigaction");
        return EXIT_FAILURE;
    }

    struct cave_demo_ready ready = {
        .magic = CAVE_DEMO_MAGIC,
        .cave_address = (uintptr_t)code_cave_start,
        .marker_address = (uintptr_t)&demo_marker,
        .cave_size = CAVE_DEMO_SIZE,
        .reserved = 0,
    };
    if (write_all(status_fd, &ready, sizeof(ready)) != 0) {
        perror("announce readiness");
        return EXIT_FAILURE;
    }

#ifdef NON_DUMPABLE
    printf("Victim PID %d published a non-dumpable executable cave\n",
           getpid());
#else
    printf("Victim PID %d published a %u-byte executable cave\n", getpid(),
           CAVE_DEMO_SIZE);
#endif
    while (running != 0) {
        pause();
    }

    close(status_fd);
    if (demo_marker != 0 || !cave_is_pristine()) {
        fprintf(stderr, "Cave bytes or marker were not restored\n");
        return EXIT_FAILURE;
    }
    puts("Victim verified its original executable bytes after resume");
    return EXIT_SUCCESS;
}
