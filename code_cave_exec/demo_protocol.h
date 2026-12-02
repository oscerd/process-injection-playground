#ifndef CODE_CAVE_DEMO_PROTOCOL_H
#define CODE_CAVE_DEMO_PROTOCOL_H

#include <stdint.h>

#define CAVE_DEMO_MAGIC UINT64_C(0x4341564544454d4f)
#define CAVE_DEMO_MARKER UINT64_C(0x434f444543415645)
#define CAVE_DEMO_SIZE 64U
#define CAVE_DEMO_STATUS_FD "CODE_CAVE_STATUS_FD"

struct cave_demo_ready {
    uint64_t magic;
    uint64_t cave_address;
    uint64_t marker_address;
    uint32_t cave_size;
    uint32_t reserved;
};

#endif
