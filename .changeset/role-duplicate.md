---
default: minor
---

# Add `dn role duplicate`, and `from=self` in role rules

`dn role duplicate <ROLE_ID> <NEW_NAME>` creates a new role with another role's description and firewall rules, so similar hosts can each get their own role without retyping the rules. `--description`, `--add-rule`, `--remove-rule`, and `--clear-rules` change the copy on the way, as on `role edit`. Rules that allow traffic from the source role keep naming the source, unless `--retarget-self` points them at the new role.

Rule specs on `role create`, `role edit`, and `role duplicate` also accept `from=self` for the role itself, matching the Terraform provider's `allowed_role_id = "self"`.
