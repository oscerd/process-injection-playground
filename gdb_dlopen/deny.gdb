set pagination off
set confirm off
set debuginfod enabled off
set breakpoint pending off
break gdb_demo_breakpoint
run
set $gdb_result = gdb_demo_load()
printf "[GDB] Inferior loader call returned %d after seccomp denial\n", $gdb_result
if $gdb_result != -1
  quit 1
end
continue
if $_exitcode != 0
  quit 1
end
quit
