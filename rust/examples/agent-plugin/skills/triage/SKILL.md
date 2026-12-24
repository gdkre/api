---
description: Run a focused first-pass binary triage workflow
---

Inspect the active binary's image summary, sections, imports, and strings first.
Group findings into capabilities (networking, filesystem, registry, crypto, anti-analysis),
cite virtual addresses using `0x`-prefixed hex, and recommend the top functions to inspect next.
