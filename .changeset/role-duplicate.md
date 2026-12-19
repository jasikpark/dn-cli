---
default: minor
---

# Add `dn role duplicate`

`dn role duplicate <ROLE_ID> <NEW_NAME>` creates a new role with another role's description and firewall rules, so similar hosts can each get their own role without retyping the rules. `--description`, `--add-rule`, `--remove-rule`, and `--clear-rules` change the copy on the way, as on `role edit`. Rules that allow traffic from the source role still name the source in the copy.
