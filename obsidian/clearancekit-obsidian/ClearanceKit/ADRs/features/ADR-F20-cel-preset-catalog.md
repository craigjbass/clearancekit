---
id: ADR-F20
domain: features
date: 2026-12-12
status: Accepted
supersedes: ADR-F04 (preset definitions as Swift source)
---
# ADR-F20: Preset Catalog as CEL Rule Files

## Context

ADR-F19 made every rule a CEL rule. The presets were still Swift source that translated `FAARule` values to CEL. The preset rules had no description, no MITRE ATT&CK technique and no test case. A change to a preset gave no check that the new CEL decides as the earlier rule did.

## Options

1. **Keep Swift source.** No build tool. The rule text stays hard to read and to validate.
2. **JSON files read at run time as app resources.** Opfilter and the app need the files at run time. A fault shows at run time.
3. **JSON files and a Swift tool in the build that writes Swift.** A fault fails the build. No file is read at run time.

## Decision

**Option 3.** The owner chose option 3.

- Each preset is `Presets/<preset id>.json` in the CEL rule JSON format. `Presets/order.json` sets the order.
- `clearancekit-cli` (`cli/`) has two commands: `validate <file>...` and `generate-presets --presets <dir> --previous <file> --output <swift file>`. The build phase "Generate Preset Catalog" in clearancekit, opfilter and clearancekitTests runs `generate-presets`.
- `Presets/previous/translated-v1.json` freezes the earlier definitions of the 48 rules. opfilter upgrades a stored copy that equals a frozen definition at start and after a signature resolution (`PresetCopyUpgradeOutcome`). A copy that the user edited stays and shows "Out of date or edited".
- Each rule has a description, MITRE IDs that are active in ATT&CK, and test cases. Equivalence tests with a CEL token guard show that the new CEL decides as the earlier rule did.
- The built-in rules have test cases.

## Consequences

- A preset fault (syntax, UUID, MITRE, test case) fails the build.
- A new `Presets/*.json` file must be in the `input-paths` of the build phase of all 3 targets. `PresetCatalogBuildPhaseTests` fails when it is not.
- The tool is a build dependency of the app and opfilter.
- The tool is not in the app bundle and signs ad hoc. #216 adds bundling, signing and XPC.
- The frozen file must not change. A change breaks the upgrade of stored copies.
- A rolled-back migration upgrades the copies one start later.
