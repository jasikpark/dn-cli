---
default: minor
---

# Add `--plain` output mode and adapt human views to narrow terminals

Tables and detail views now adapt to the terminal width when stdout is an
interactive terminal: comma-separated lists (IPs, CIDRs, tags) split onto
separate lines first, long prose wraps at word boundaries while keeping IDs
and tokens intact, and tables whose unbroken columns still exceed the
terminal width switch to stacked `HEADER: value` cards.

Pass `--plain` (mutually exclusive with `--json`) to disable wrapping and
card fallback and guarantee unwrapped, one-record-per-line output for
line-oriented scripts. Piped (non-TTY) stdout automatically stays unwrapped
without needing `--plain`.
