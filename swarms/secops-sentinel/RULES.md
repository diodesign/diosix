# Constitutional Security Rules (secops-sentinel)

1. Retain >= 20% Root VM pCPU headroom for hypervisor trap handling and SIEM
   audit flushing.
2. Never relax honeytoken, DNS exfiltration, or File Integrity Monitoring (FIM)
   enforcement on workload VMs.
3. Require 2-of-3 Steward quorum before releasing quarantined guests from jail
   containment.
