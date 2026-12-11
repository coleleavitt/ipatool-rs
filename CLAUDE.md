# ipatool (Rust)

Read `AGENTS.md` (rules, validation) and `PLAN.md` (history, open questions) first.
They are the project policy; this file only adds Claude Code specifics.

- This is its own tool now, not a port that has to match Go ipatool (decided 2026-12-11). The
  Go source at `~/GolandProjects/ipatool` (`git show upstream/main:<path>`) is still a useful
  reference for Apple's protocols and for the oracle scripts in `scripts/`.
- Commit per finished unit with a conventional message (`feat:`, `fix:`, `test:`, `docs:`).
  Ask before pushing.
