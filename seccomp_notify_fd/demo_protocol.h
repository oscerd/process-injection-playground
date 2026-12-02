#ifndef SECCOMP_NOTIFY_FD_DEMO_PROTOCOL_H
#define SECCOMP_NOTIFY_FD_DEMO_PROTOCOL_H

#include <stdint.h>

#define SECCOMP_DEMO_MAGIC UINT64_C(0x5345434e4f544946)
#define SECCOMP_DEMO_SOCKET_FD "SECCOMP_DEMO_SOCKET_FD"
#define SECCOMP_DEMO_MARKER_FD "SECCOMP_DEMO_MARKER_FD"
#define SECCOMP_DEMO_EXPECT_DENY "SECCOMP_DEMO_EXPECT_DENY"

struct seccomp_demo_listener_record {
    uint64_t magic;
    int32_t target_pid;
    uint32_t reserved;
};

#endif
