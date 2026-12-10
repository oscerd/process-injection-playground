SUBDIRS := ptrace ptrace_seize ptrace_traceme ptrace_restore code_cave_exec \
	thread_hijack vdso_hijack process_hollowing ld_preload ld_audit proc_mem \
	dlopen_inject gdb_dlopen remote_memfd_dlopen process_vm_writev fini_array_hijack \
	remote_mmap_exec signal_handler_hijack seccomp_notify_fd memfd_dlopen

.PHONY: all clean test $(SUBDIRS)

all: $(SUBDIRS)

$(SUBDIRS):
	$(MAKE) -C $@

test: all
	$(MAKE) -C ptrace_seize test
	$(MAKE) -C ptrace_traceme test
	$(MAKE) -C ptrace_restore test
	$(MAKE) -C code_cave_exec test
	$(MAKE) -C thread_hijack test
	$(MAKE) -C vdso_hijack test
	$(MAKE) -C process_hollowing test
	$(MAKE) -C ld_audit test
	$(MAKE) -C proc_mem test
	$(MAKE) -C gdb_dlopen test
	$(MAKE) -C remote_memfd_dlopen test
	$(MAKE) -C process_vm_writev test
	$(MAKE) -C fini_array_hijack test
	$(MAKE) -C remote_mmap_exec test
	$(MAKE) -C signal_handler_hijack test
	$(MAKE) -C seccomp_notify_fd test
	$(MAKE) -C memfd_dlopen test

clean:
	@set -e; for directory in $(SUBDIRS); do \
		$(MAKE) -C "$$directory" clean; \
	done
