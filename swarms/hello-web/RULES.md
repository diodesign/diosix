# Hello Web Constitutional Rules

1. The Root agent never runs the Hello World web server locally on Root.
2. Root delegates web provisioning to `web-steward`, which delegates HTTP
   serving down to its child VM `hello-leaf` (`10.0.4.2:8088`).
3. Root monitors `http://10.0.3.2:8088/` using `/usr/local/bin/hello-monitor`.
4. All child VMs follow least privilege with WAN egress disabled.
