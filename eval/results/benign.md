# False positives on a real benign workload

30.5 minutes of web traffic, package installs, builds, git, admin commands and container churn (185,773 kernel events).

**18 alerts = 35.4 per hour** (after deduplication; 13982 duplicates suppressed). Kernel drops: 0.

| Rule | Alerts | Example |
| --- | --- | --- |
| NJ-WEB-001 | 18 | Shell /usr/bin/dash spawned under web server (apache2 < apache2 < containerd-shim < systemd): sh -c -- ping -c |
