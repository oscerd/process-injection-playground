CC ?= gcc
CPPFLAGS := -D_GNU_SOURCE
CFLAGS := -std=c11 -Wall -Wextra -Wpedantic -O2 -g

.PHONY: all clean test

all: supervisor demo_lib.so victim-process/sample

supervisor: supervisor.c demo_protocol.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $<

demo_lib.so: demo_lib.c demo_protocol.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -fPIC -shared -o $@ $<

victim-process/sample: victim-process/sample.c demo_protocol.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< -ldl

test: all
	@set -e; for mode in inject deny; do \
		status=0; ./supervisor --mode "$$mode" --library ./demo_lib.so \
			--spawn ./victim-process/sample || status=$$?; \
		if [ "$$status" -eq 77 ]; then \
			echo "[SKIP] Seccomp notification $$mode mode is unavailable"; \
		elif [ "$$status" -ne 0 ]; then \
			exit "$$status"; \
		fi; \
	done

clean:
	rm -f supervisor demo_lib.so victim-process/sample
