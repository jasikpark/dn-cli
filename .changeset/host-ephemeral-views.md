---
default: patch
---

Show the `ephemeral` state in the host `get` and `list` views. `dn host get`
prints an `Ephemeral: yes` line when the host is set to be deleted
automatically; `dn host list` adds an `EPHEMERAL` column that shows `yes`
for the same hosts and is blank otherwise. Absent means not ephemeral — the
API defaults it to false.
