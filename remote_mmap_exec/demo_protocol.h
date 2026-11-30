#ifndef REMOTE_MMAP_EXEC_DEMO_PROTOCOL_H
#define REMOTE_MMAP_EXEC_DEMO_PROTOCOL_H

#include <stdint.h>

#define MMAP_DEMO_MAGIC UINT64_C(0x4d4d415044454d4f)
#define MMAP_DEMO_READY_FD "MMAP_DEMO_READY_FD"
#define MMAP_DEMO_MARKER_FD "MMAP_DEMO_MARKER_FD"
#define MMAP_DEMO_PATCH_SIZE 8U
#define MMAP_DEMO_INITIAL_MARKER UINT64_C(0x1122334455667788)
#define MMAP_DEMO_EXECUTED_MARKER UINT64_C(0xdecafbadcafef00d)

struct mmap_demo_ready {
    uint64_t magic;
    uint64_t patch_address;
    uint64_t marker_address;
    uint64_t initial_marker;
    uint64_t executed_marker;
    uint32_t expects_exec_denial;
    uint32_t reserved;
};

#endif
