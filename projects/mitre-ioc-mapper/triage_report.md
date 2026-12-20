# MITRE & Pyramid of Pain Triage Report

| Priority | Pyramid Tier | Pain | Indicator | MITRE ID | Tactic | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| P1 - Critical | TTPs | Tough | `powershell -enc <payload>` | `T1059.001` | Execution | Encoded PowerShell mapped to Sigma rule |
| P2 - High | Host / Network Artifacts | Annoying | `schtasks /create /tn UpdaterSync` | `T1053.005` | Persistence | Scheduled task persistence indicator |
| P3 - Medium | Domain Names | Simple | `suspicious-c2-example.test` | `N/A` | Command and Control | DNS sinkhole/block candidate |
| P3 - Medium | IP Addresses | Easy | `198.51.100.45` | `N/A` | Command and Control | Outbound IP blocked at firewall |
| P4 - Low | Hash Values | Trivial | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | `T1059.001` | Execution | Initial sample blocked by hash in Summit |
