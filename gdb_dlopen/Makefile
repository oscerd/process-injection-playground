CC ?= gcc
CPPFLAGS := -D_GNU_SOURCE
CFLAGS := -std=c11 -Wall -Wextra -Wpedantic -O2 -g
VICTIM_FLAGS := -fno-pie -no-pie -fno-omit-frame-pointer

.PHONY: all clean test run deny

all: demo_lib.so victim-process/sample victim-process/seccomp_denied

demo_lib.so: demo_lib.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -fPIC -shared -o $@ $<

victim-process/sample: victim-process/sample.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(VICTIM_FLAGS) -o $@ $< -ldl

victim-process/seccomp_denied: victim-process/sample.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(VICTIM_FLAGS) -DBLOCK_OPENAT -o $@ $< -ldl

run: all
	@if ! command -v gdb >/dev/null 2>&1; then \
		echo "[SKIP] GDB is unavailable"; \
	else \
		GDB_DEMO_LIBRARY="$(abspath demo_lib.so)" \
			gdb --batch --quiet -x inject.gdb --args ./victim-process/sample; \
	fi

deny: all
	@if ! command -v gdb >/dev/null 2>&1; then \
		echo "[SKIP] GDB is unavailable"; \
	else \
		GDB_DEMO_LIBRARY="$(abspath demo_lib.so)" \
			gdb --batch --quiet -x deny.gdb --args ./victim-process/seccomp_denied; \
	fi

test: run deny

clean:
	rm -f demo_lib.so victim-process/sample victim-process/seccomp_denied
