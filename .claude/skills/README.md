# Vendored skills

Third-party skills vendored for the ZK workstream. All three are MIT licensed, and each keeps its upstream `LICENSE` alongside its `SKILL.md`. None of them ship in any AGT artifact; they are development tooling for this branch only.

| Skill | Upstream | License | Applies to |
|---|---|---|---|
| `avoid-ai-writing` | [conorbronsdon/avoid-ai-writing](https://github.com/conorbronsdon/avoid-ai-writing) | MIT (c) 2026 Conor Bronsdon | Every doc, spec, ADR and changelog entry |
| `ponytail`, `ponytail-review`, `ponytail-audit`, `ponytail-debt`, `ponytail-gain`, `ponytail-help` | [DietrichGebert/ponytail](https://github.com/DietrichGebert/ponytail) | MIT (c) 2026 DietrichGebert | Every code change |
| `rust-skills` | [leonardomso/rust-skills](https://github.com/leonardomso/rust-skills) | MIT (c) 2025 Leonardo Maldonado | The Rust crates (PRs 1, 2, 3) |

## What was vendored, and what was left out

`avoid-ai-writing`: the single `SKILL.md`. The upstream root copy and the plugin copy are byte-identical, so only one is here.

`ponytail`: the six skills from `skills/`. The upstream plugin also ships Node hooks that give always-on activation. Those are not vendored, so the skills work but activate only when invoked. Run `/plugin marketplace add DietrichGebert/ponytail` and `/plugin install ponytail@ponytail` if you want the hook behavior; it needs `node` on PATH.

`rust-skills`: `SKILL.md` (the index) and all 265 files under `rules/`. Both are required, because `SKILL.md` is an index that loads individual rules on demand. The upstream `checks/` tooling and docs were not vendored.

## Known conflict

`rust-skills` targets Rust 1.96 and the 2024 edition. This repo pins `rust-version = "1.89"` and edition 2021 in `agent-governance-rust/Cargo.toml`, and SP1 and RISC Zero pin their own guest toolchains, which typically lag further. Some rules will not apply to the zkVM guest. The `agent-governance-zk` workspace's edition and MSRV follow from the backend chosen in the spike; see `.claude/zk/ZK-FORK-BUILD-PLAN.md`.

## Updating

These are copies, not submodules. To refresh one, re-clone upstream and copy the same paths listed above. Keep the `LICENSE` file next to the `SKILL.md`.
