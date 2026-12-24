# Example Pseudocode Language (`example.pseudo-lang`)

Complete standalone example adding a custom pseudocode language (`example.pseudo.python`) and secondary IL tier (`example.il.stack`) without modifying GDK.

## Features
- Supported analysis data declaration (`requiredData`) and graceful `Unavailable` handling when data is missing
- Structured tokens (`MappedToken`), custom role alias (`pseudo.opcode`), hover details, and unmapped punctuation
- Explicit source mappings (`address`, `address_range`, `fold_end_line`)
- Listing, linear, and graph presentations (`OutputGraph` from `cfg_blocks`)
- Contextual cursor highlighting
- Source jumps (`target_address`) and cross-references (`xref_address`)
- Revision-based invalidation
- Request cancellation (`Event::Cancel` / `UiEvent::CancelRequest`)
