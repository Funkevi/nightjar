# False positives on a real benign workload

30.3 minutes of web traffic, package installs, builds, git, admin commands and container churn (222,717 kernel events).

**86 alerts = 170.2 per hour** (after deduplication; 16882 duplicates suppressed). Kernel drops: 0.

| Rule | Alerts | Example |
| --- | --- | --- |
| NJ-CRD-001 | 42 | dpkg-preconfigu read /etc/shadow: /usr/bin/perl /usr/sbin/dpkg-preconfigure --apt |
| NJ-NET-001 | 23 | dockerd opened a packet (AF_PACKET) socket: /usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd. |
| NJ-WEB-001 | 21 | Shell /usr/bin/dash spawned under web server (apache2 < apache2 < containerd-shim < systemd): sh -c -- ping -c |
