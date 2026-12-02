CC ?= gcc
CPPFLAGS := -D_GNU_SOURCE
CFLAGS := -std=c11 -Wall -Wextra -Wpedantic -O2 -g
VICTIM_FLAGS := -fno-pie -no-pie

.PHONY: all clean test

all: injector victim-process/sample victim-process/non_dumpable

injector: injector.c demo_protocol.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $<

victim-process/sample: victim-process/sample.c victim-process/code_cave.S demo_protocol.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(VICTIM_FLAGS) -o $@ \
		victim-process/sample.c victim-process/code_cave.S

victim-process/non_dumpable: victim-process/sample.c victim-process/code_cave.S demo_protocol.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(VICTIM_FLAGS) -DNON_DUMPABLE -o $@ \
		victim-process/sample.c victim-process/code_cave.S

test: all
	@status=0; ./injector --spawn ./victim-process/sample || status=$$?; \
	if [ "$$status" -eq 77 ]; then \
		echo "[SKIP] code-cave ptrace attach is blocked"; \
		exit 0; \
	elif [ "$$status" -ne 0 ]; then \
		exit "$$status"; \
	fi; \
	./injector --expect-denied ./victim-process/non_dumpable

clean:
	rm -f injector victim-process/sample victim-process/non_dumpable
