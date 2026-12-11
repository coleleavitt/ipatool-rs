# Code style

- Follow `AGENTS.md` code rules. Code that came from Go keeps the Go name in snake_case so the
  source stays findable (`lookupEntity` → `lookup_entity`).
- Prefer newtypes for validated values (`CountryCode`), enums for closed sets (`Platform`).
- No placeholder crates, no compatibility shims, no speculative options.
- Command line: plain clap. Boolean flags are switches (`--purchase`, not `--purchase=true`),
  optional values are `Option<T>`, and a flag that tunes one rare case does not get added; pick
  the behavior that works and make it the default.
