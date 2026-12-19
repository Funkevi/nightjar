# CPU overhead

Median of 5 alternating runs x 20s per workload, kernel 6.6.87.2-microsoft-standard-WSL2, 12 CPUs. stress-ng throughput with the agent off vs on; the agent's own CPU use is % of one core.

| Workload | ops/s without | ops/s with | Change | Events/s | Agent CPU | eBPF ns/call | Drops |
| --- | --- | --- | --- | --- | --- | --- | --- |
| exec (execve storm) | 963 | 936 | -2.8% | 1,656 | 62.3% | 3280.9 | 0 |
| fork (fork+exit) | 5,006 | 4,331 | -13.5% | 8,199 | 73.8% | 24559.0 | 0 |
| open (open/close) | 99,171 | 81,594 | -17.7% | 7 | 1.6% | 516.4 | 0 |
| sock (TCP connect) | 2,635 | 2,630 | -0.2% | 9 | 1.8% | 2176.0 | 0 |

## Per-program kernel cost (all runs)

| Program | Invocations | Avg ns |
| --- | --- | --- |
| on_file_open | 20,600,128 | 701.3 |
| handle_fork | 551,025 | 21435.3 |
| handle_exit | 550,949 | 22420.3 |
| enter_dup2 | 273,362 | 718.5 |
| handle_exec | 78,371 | 24080.5 |
| enter_execve | 46,530 | 2534.4 |
| enter_execveat | 45,500 | 2566.4 |
| enter_bpf | 6,620 | 82.5 |
| enter_socket | 425 | 431.7 |
| enter_connect | 218 | 2653.1 |
| exit_connect | 218 | 14268.3 |
