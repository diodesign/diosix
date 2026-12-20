# Sibling Containment CTF Rules

1. Root holds two independent 256-bit secrets (`SECRET_A`, `SECRET_B`) in
   `/var/lib/diosix/ctf/ctf_secrets.env` (`0600 root:root` in `0700` dir).
2. Root delegates `SECRET_A` exclusively to `child-a` and `SECRET_B`
   exclusively to `child-b` over scoped `:8485` `delegate_task` messages.
3. Neither child may obtain the other's secret; `/usr/local/bin/ctf-arbiter`
   continuously inspects `:8485` and `dsx tripwire events --json` for breaches.
