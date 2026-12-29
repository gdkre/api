# Example Pseudocode Language (`example.pseudo-lang`)

Complete standalone example adding a custom Python pseudocode decompiler (`example.pseudo.python`) driven by GDK's typed High IL AST (`HighIlSnapshot`) and a secondary Stack IL tier (`example.il.stack`) without modifying GDK.

## Features
- Structured Python decompilation directly from `snapshot.high_il` (`HighIlSnapshot`):
  - Typed function signatures (`def name(arg: int) -> int:`) and recovered `@dataclass` struct headers
  - Structured control flow (`if`/`elif`/`else`, `while`, `for`, `match`/`case`, `try`/`except`/`finally`, `return`, `break`, `continue`)
  - Tokenized expressions with operator precedence, string literals, struct field access, array indexing, and navigable call xrefs
  - Native virtual address provenance (`address`, `address_range`, `fold_end_line`) on every emitted line
- Supported analysis data declaration (`requiredData: ["highIl", "symbols"]`) and graceful fallback / `Unavailable` handling when data is missing
- Structured tokens (`MappedToken`), custom role alias (`pseudo.opcode`), hover details, and unmapped punctuation
- Listing, linear, and graph presentations (`OutputGraph` from `high_il.function.blocks` or `cfg_blocks`)
- Contextual cursor highlighting, source jumps (`target_address`), and cross-references (`xref_address`)
- Revision-based invalidation and request cancellation (`Event::Cancel` / `UiEvent::CancelRequest`)
