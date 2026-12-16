# Windows event forwarding

The `Shahinda` branch (`04883fb`) contributed the Windows Event Log to NXLog to UDP collector workflow. The supported receiver is `python -m netguard.service`. Its shared normalizer accepts NXLog JSON, legacy `MSWinEventLog` records and the project's PowerShell text format. It stores alerts through the same path as Linux, Cisco and ML alerts.

On the Windows VM, configure NXLog to read Windows events with `im_msvistalog`, serialize records with `xm_json` and `to_json()`, and forward them over `om_udp`. Set the destination to the collector address reachable from the VM and use the service's configured syslog port. The isolated Docker project binds its host syslog port to loopback. A separate deployment must supply an explicitly authorized listener and network path for the VM.

Verify that a forwarded event includes `EventTime`, `Hostname`, `EventID` and `Message`. `TargetUserName` is optional. Generate a normal Windows event, then verify the timestamp, host and event code in the dashboard. UDP has no delivery acknowledgement. Compare sender and receiver counts when investigating missing events.

The original Windows load and latency scripts and historical logs remain reachable from `Shahinda`. Review the scripts against the current receiver and sanitize the logs before using either as shared test data. The fixture suite currently verifies format compatibility without a Windows VM.
