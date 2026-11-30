CC ?= gcc
CPPFLAGS := -D_GNU_SOURCE
CFLAGS := -std=c11 -Wall -Wextra -Wpedantic -O2 -g

VICTIMS := victim-process/no_relro victim-process/full_relro

.PHONY: all clean test

all: injector $(VICTIMS)

injector: injector.c demo_protocol.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $<

victim-process/no_relro: victim-process/sample.c demo_protocol.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -fno-pie -no-pie -Wl,-z,norelro -o $@ $<

victim-process/full_relro: victim-process/sample.c demo_protocol.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -DFULL_RELRO -fno-pie -no-pie \
		-Wl,-z,relro,-z,now -o $@ $<

test: all
	@set -e; for victim in $(VICTIMS); do \
		status=0; ./injector --spawn "./$$victim" || status=$$?; \
		if [ "$$status" -eq 77 ]; then \
			echo "[SKIP] Cross-process access is blocked for $$victim"; \
		elif [ "$$status" -ne 0 ]; then \
			exit "$$status"; \
		fi; \
	done

clean:
	rm -f injector $(VICTIMS)
