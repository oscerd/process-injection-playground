#ifndef SIGNAL_HANDLER_HIJACK_DEMO_PROTOCOL_H
#define SIGNAL_HANDLER_HIJACK_DEMO_PROTOCOL_H

#include <stdint.h>

#define SIGNAL_DEMO_MAGIC UINT64_C(0x534947414354444d)
#define SIGNAL_DEMO_READY_FD "SIGNAL_DEMO_READY_FD"
#define SIGNAL_DEMO_MARKER_FD "SIGNAL_DEMO_MARKER_FD"
#define SIGNAL_DEMO_PATCH_SIZE 8U
#define SIGNAL_DEMO_ACTION_SIZE 32U

struct signal_demo_ready {
    uint64_t magic;
    uint64_t patch_address;
    uint64_t scratch_address;
    uint64_t original_handler;
    uint64_t redirected_handler;
    uint32_t expects_denial;
    uint32_t reserved;
};

#endif
