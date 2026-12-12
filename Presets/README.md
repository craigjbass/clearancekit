# Presets

Each file `Presets/<preset id>.json` is one built-in preset. The file uses the CEL rule JSON format (`schemaVersion` 1). `order.json` sets the order of the presets in the app. `previous/` holds frozen earlier definitions of the 48 preset rules: `translated-v1.json` (the rules translated from the Swift presets) and `catalog-v1.json` (the first JSON catalog). Do not edit these files: opfilter uses them to find stored copies that it can upgrade at start.

## Add a preset

1. Create `Presets/<preset id>.json`. Use `uuidgen` for every rule `id`. Never write a UUID by hand.
2. Give each rule a `description`, at least one `mitre` ID and test cases in `tests`. Each MITRE ID must be in `MITRETechniqueCatalog` and must not be deprecated or revoked.
3. Add the preset ID to `Presets/order.json`.
4. Add `$(SRCROOT)/Presets/<preset id>.json` to the `input-paths` of the "Generate Preset Catalog" build phase in `clearancekit.xcodeproj/project.xcproj`. Do this in all 3 targets: clearancekit, opfilter and clearancekitTests. `PresetCatalogBuildPhaseTests` fails if a file is missing from one target.
5. Add test cases to each rule inside its JSON (`tests`). Add equivalence or behaviour tests for each rule in `Tests/`.

## Change a preset

Change the rule in its file. Keep the rule UUID. The database signing system uses the UUID as a key. The start upgrade replaces only stored copies that equal a version in a frozen file. The build phase passes each frozen file with `--previous`, in the order `translated-v1.json`, `catalog-v1.json`. A stored copy that equals no frozen version shows "Out of date or edited" in the app. The user uses Update to replace it.

## Validate

Build the `clearancekit-cli` scheme, then run:

```bash
CLI="$(xcodebuild -scheme clearancekit-cli -showBuildSettings | awk '/ BUILT_PRODUCTS_DIR =/{print $3}')/clearancekit-cli"
find Presets -maxdepth 1 -name '*.json' ! -name order.json -print0 | xargs -0 "$CLI" validate
```

`order.json` is not a preset file. Do not pass it to `validate`.

Exit code 0 means no fault. Exit code 1 means a fault in a file. Exit code 2 means a usage error. A fault line has the form `<path>:<line>: error: [rule <UUID>: ]<text>`.

## Build

The "Generate Preset Catalog" build phase runs `clearancekit-cli generate-presets` and writes the Swift catalog. A fault in any preset file fails the build of clearancekit, opfilter and clearancekitTests. A build with no change in the inputs does not run the phase again.
