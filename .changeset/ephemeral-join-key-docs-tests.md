---
default: patch
---

Document `join-key create --ephemeral` in the skill reference and cover it
with integration tests (create sends `ephemeral: true` only when flagged;
`get`/`list` show it only when set).
