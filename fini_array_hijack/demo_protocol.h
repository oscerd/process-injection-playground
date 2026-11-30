#ifndef FINI_ARRAY_HIJACK_DEMO_PROTOCOL_H
#define FINI_ARRAY_HIJACK_DEMO_PROTOCOL_H

#include <stdint.h>

#define FINI_DEMO_MAGIC UINT64_C(0x46494e4944454d4f)
#define FINI_DEMO_READY_FD "FINI_DEMO_READY_FD"
#define FINI_DEMO_CONTROL_FD "FINI_DEMO_CONTROL_FD"
#define FINI_DEMO_STATUS_FD "FINI_DEMO_STATUS_FD"

struct fini_demo_ready {
    uint64_t magic;
    uintptr_t slot_address;
    uintptr_t original_target;
    uintptr_t redirected_target;
    uint32_t expects_denial;
    uint32_t reserved;
};

#endif
