#include <stdio.h>

__attribute__((constructor)) static void announce_load(void) {
    fputs("[GDB_DEMO] Benign library constructor executed\n", stderr);
}

int demo_entry(void) {
    return 42;
}
