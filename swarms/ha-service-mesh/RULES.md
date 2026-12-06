# Constitutional Safety Rules (ha-service-mesh)

1. Retain at least 20% Root VM pCPU headroom and 128 MiB DRAM safety margin.
2. Never pass upstream LLM API keys or host SSH keys into child VMs.
3. Preserve minimum replica floors (`edge-http >= 1`) and refuse unratified
   volume encryption or wipe operations.
4. Keep leaf workload VMs free of LLM token grants unless explicitly approved.
