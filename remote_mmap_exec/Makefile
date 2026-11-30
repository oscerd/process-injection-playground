CC ?= gcc
CPPFLAGS := -D_GNU_SOURCE
CFLAGS := -std=c11 -Wall -Wextra -Wpedantic -O2 -g

VICTIMS := victim-process/sample victim-process/seccomp_denied

.PHONY: all clean test

all: injector $(VICTIMS)

injector: injector.c demo_protocol.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $<

victim-process/sample: victim-process/sample.c demo_protocol.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -fno-pie -no-pie -o $@ $<

victim-process/seccomp_denied: victim-process/sample.c demo_protocol.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -DBLOCK_EXEC_MPROTECT -fno-pie -no-pie \
		-o $@ $<

test: all
	@set -e; for victim in $(VICTIMS); do \
		status=0; ./injector --spawn "./$$victim" || status=$$?; \
		if [ "$$status" -eq 77 ]; then \
			echo "[SKIP] Remote mapping operations are blocked for $$victim"; \
		elif [ "$$status" -ne 0 ]; then \
			exit "$$status"; \
		fi; \
	done

clean:
	rm -f injector $(VICTIMS)
