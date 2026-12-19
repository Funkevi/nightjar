# CPU overhead

Median of 5 alternating runs x 20s per workload, kernel 6.6.87.2-microsoft-standard-WSL2, 12 CPUs. stress-ng throughput with the agent off vs on; the agent's own CPU use is % of one core.

| Workload | ops/s without | ops/s with | Change | Events/s | Agent CPU | eBPF ns/call | Drops |
| --- | --- | --- | --- | --- | --- | --- | --- |
| exec (execve storm) | 1,028 | 953 | -7.3% | 1,719 | 54.7% | 2292.7 | 0 |
| fork (fork+exit) | 5,191 | 4,886 | -5.9% | 9,255 | 15.1% | 2490.3 | 0 |
| open (open/close) | 109,695 | 97,567 | -11.1% | 7 | 2.3% | 480.0 | 0 |
| sock (TCP connect) | 2,801 | 3,059 | +9.2% | 9 | 2.8% | 639.6 | 0 |

## Per-program kernel cost (all runs)

| Program | Invocations | Avg ns |
| --- | --- | --- |
| on_file_open | 24,269,917 | 647.1 |
| handle_fork | 647,812 | 3074.5 |
| handle_exit | 647,737 | 3275.4 |
| enter_dup2 | 295,352 | 699.6 |
| handle_exec | 84,603 | 12585.7 |
| enter_execve | 50,857 | 2210.6 |
| enter_execveat | 48,510 | 2175.8 |
| enter_bpf | 6,620 | 77.3 |
| enter_socket | 478 | 361.9 |
| enter_connect | 236 | 2834.6 |
| exit_connect | 236 | 3840.7 |
| enter_dup3 | 2 | 1299.5 |
| enter_fsopen | 2 | 3482.5 |
| enter_mount | 2 | 3293.5 |
| enter_rename | 2 | 3076.0 |
| enter_memfd_create | 1 | 3936.0 |
| enter_renameat | 1 | 1976.0 |
