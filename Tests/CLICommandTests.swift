import Foundation
import Testing

@Suite("clearancekit-cli command")
struct CLICommandTests {
    private enum Fixture {
        static let safariRuleID = "55EAE72A-A7CB-4CEC-BCA0-04AC4848C231"
        static let notesRuleID = "8B880F62-0EB1-425E-B922-CA47A35E5AAD"
        static let previousRuleID = "AE45FA48-FC91-411B-A270-A9E1CA61E4E8"

        static let usage = """
            usage: clearancekit-cli validate <file>...
                   clearancekit-cli generate-presets --presets <dir> --previous <file> --output <swift file>

            """

        static func testCase(name: String, processPath: String, signingID: String, expect: String) -> String {
            #"{"name": "\#(name)", "event": {"path": "/Users/a/Library/Safari/History.db", "access": "READ", "operation": "open"}, "process": {"path": "\#(processPath)", "teamID": "apple", "signingID": "\#(signingID)"}, "expect": "\#(expect)"}"#
        }

        static let catIsDenied = testCase(name: "cat is denied", processPath: "/bin/cat", signingID: "com.apple.cat", expect: "DENY")
        static let catIsAllowed = testCase(name: "cat is allowed", processPath: "/bin/cat", signingID: "com.apple.cat", expect: "ALLOW")
        static let safariIsAllowed = testCase(
            name: "Safari is allowed",
            processPath: "/Applications/Safari.app/Contents/MacOS/Safari",
            signingID: "com.apple.Safari",
            expect: "ALLOW"
        )

        static func rule(id: String = safariRuleID, tests: [String] = [catIsDenied, safariIsAllowed]) -> String {
            #"{"id": "\#(id)", "title": "Protect Safari data", "description": "Only Safari reads its data.", "mitre": ["T1555"], "applies": {"path": "/Users/*/Library/Safari"}, "evaluate": "process.signature in ['apple:com.apple.Safari'] ? ALLOW : DENY", "tests": [\#(tests.joined(separator: ", "))]}"#
        }

        static func preset(id: String = "safari", rules: [String] = [rule()]) -> String {
            """
            {
              "schemaVersion": 1,
              "id": "\(id)",
              "appName": "Safari",
              "appBundlePath": "/Applications/Safari.app",
              "description": "Protects Safari data.",
              "symbolName": null,
              "isExperimental": false,
              "rules": [
                \(rules.joined(separator: ",\n    "))
              ]
            }

            """
        }

        static let notesPreset = preset(id: "notes", rules: [rule(id: notesRuleID)])
        static let order = "[\"safari\", \"notes\"]\n"
        static let previous = "[\n  \(rule(id: previousRuleID))\n]\n"

        static let generateArguments = [
            "generate-presets",
            "--presets", "Presets",
            "--previous", "Presets/previous/translated-v1.json",
            "--output", "Build/PresetCatalog.generated.swift"
        ]

        static func presetFolder(previous: String = previous, safari: String = preset()) -> FakeCLIFileSystem {
            FakeCLIFileSystem(
                files: [
                    "Presets/safari.json": safari,
                    "Presets/notes.json": notesPreset,
                    "Presets/order.json": order,
                    "Presets/previous/translated-v1.json": previous
                ],
                directories: ["Presets": ["notes.json", "order.json", "previous", "safari.json"]]
            )
        }
    }

    private struct FakeReadError: LocalizedError {
        var errorDescription: String? { "no such file" }
    }

    // Like the real file system, a write of the same text leaves the file untouched and records no write.
    private final class FakeCLIFileSystem: CLIFileSystem {
        private(set) var files: [String: String]
        private let directories: [String: [String]]
        private(set) var writtenPaths: [String] = []

        init(files: [String: String], directories: [String: [String]] = [:]) {
            self.files = files
            self.directories = directories
        }

        func read(_ path: String) throws -> String {
            guard let text = files[path] else { throw FakeReadError() }
            return text
        }

        func list(_ directory: String) throws -> [String] {
            guard let names = directories[directory] else { throw FakeReadError() }
            return names
        }

        func writeIfChanged(_ text: String, to path: String) throws {
            guard files[path] != text else { return }
            files[path] = text
            writtenPaths.append(path)
        }
    }

    @Test("validate of a valid rule file exits 0")
    func validateOfValidRuleFileExitsZero() {
        let fileSystem = FakeCLIFileSystem(files: ["rules/safari.json": Fixture.rule()])

        let result = CLICommand.run(arguments: ["validate", "rules/safari.json"], fileSystem: fileSystem)

        #expect(result == CLIResult(exitCode: 0, standardOutput: "rules/safari.json: valid.\n", standardError: ""))
    }

    @Test("validate of a valid preset file exits 0")
    func validateOfValidPresetFileExitsZero() {
        let fileSystem = FakeCLIFileSystem(files: ["Presets/safari.json": Fixture.preset()])

        let result = CLICommand.run(arguments: ["validate", "Presets/safari.json"], fileSystem: fileSystem)

        #expect(result == CLIResult(exitCode: 0, standardOutput: "Presets/safari.json: valid.\n", standardError: ""))
    }

    @Test("validate of a file with a fault exits 1 and prints the finding line")
    func validateOfFileWithFaultExitsOne() {
        let fileSystem = FakeCLIFileSystem(files: [
            "rules/safari.json": Fixture.rule(tests: [Fixture.catIsDenied, Fixture.safariIsAllowed, Fixture.catIsAllowed])
        ])

        let result = CLICommand.run(arguments: ["validate", "rules/safari.json"], fileSystem: fileSystem)

        #expect(result == CLIResult(
            exitCode: 1,
            standardOutput: "",
            standardError: "rules/safari.json:1: error: rule 55EAE72A-A7CB-4CEC-BCA0-04AC4848C231: cat is allowed: expected ALLOW, got DENY.\n"
        ))
    }

    @Test("validate of a preset file uses the preset checks")
    func validateOfPresetFileUsesPresetChecks() {
        let fileSystem = FakeCLIFileSystem(files: [
            "Presets/safari.json": Fixture.preset(rules: [Fixture.rule(), Fixture.rule()])
        ])

        let result = CLICommand.run(arguments: ["validate", "Presets/safari.json"], fileSystem: fileSystem)

        #expect(result == CLIResult(
            exitCode: 1,
            standardOutput: "",
            standardError: "Presets/safari.json:11: error: rule 55EAE72A-A7CB-4CEC-BCA0-04AC4848C231: the rule ID is also used by an earlier rule in this file.\n"
        ))
    }

    @Test("validate of a missing file exits 2")
    func validateOfMissingFileExitsTwo() {
        let fileSystem = FakeCLIFileSystem(files: ["rules/safari.json": Fixture.rule()])

        let result = CLICommand.run(arguments: ["validate", "rules/missing.json", "rules/safari.json"], fileSystem: fileSystem)

        #expect(result == CLIResult(
            exitCode: 2,
            standardOutput: "rules/safari.json: valid.\n",
            standardError: "error: cannot read rules/missing.json: no such file\n"
        ))
    }

    @Test("validate with no files exits 2 with usage")
    func validateWithNoFilesExitsTwo() {
        let result = CLICommand.run(arguments: ["validate"], fileSystem: FakeCLIFileSystem(files: [:]))

        #expect(result == CLIResult(exitCode: 2, standardOutput: "", standardError: Fixture.usage))
    }

    @Test("no arguments exits 2 with usage")
    func noArgumentsExitsTwoWithUsage() {
        let result = CLICommand.run(arguments: [], fileSystem: FakeCLIFileSystem(files: [:]))

        #expect(result == CLIResult(exitCode: 2, standardOutput: "", standardError: Fixture.usage))
    }

    @Test("unknown command exits 2")
    func unknownCommandExitsTwo() {
        let result = CLICommand.run(arguments: ["install"], fileSystem: FakeCLIFileSystem(files: [:]))

        #expect(result == CLIResult(exitCode: 2, standardOutput: "", standardError: "error: unknown command \"install\".\n" + Fixture.usage))
    }

    @Test("generate-presets with a missing option exits 2 with usage")
    func generatePresetsWithMissingOptionExitsTwo() {
        let fileSystem = Fixture.presetFolder()

        let result = CLICommand.run(arguments: ["generate-presets", "--presets", "Presets", "--previous", "Presets/previous/translated-v1.json"], fileSystem: fileSystem)

        #expect(result == CLIResult(exitCode: 2, standardOutput: "", standardError: Fixture.usage))
        #expect(fileSystem.writtenPaths == [])
    }

    @Test("generate-presets writes the writer source and exits 0")
    func generatePresetsWritesWriterSource() throws {
        let fileSystem = Fixture.presetFolder()
        let expectedSource = try Self.expectedWriterSource()

        let result = CLICommand.run(arguments: Fixture.generateArguments, fileSystem: fileSystem)

        #expect(result == CLIResult(exitCode: 0, standardOutput: "", standardError: ""))
        #expect(fileSystem.writtenPaths == ["Build/PresetCatalog.generated.swift"])
        #expect(fileSystem.files["Build/PresetCatalog.generated.swift"] == expectedSource)
    }

    @Test("generate-presets with a fault writes nothing and exits 1")
    func generatePresetsWithFaultWritesNothing() {
        let fileSystem = Fixture.presetFolder(safari: Fixture.preset(rules: [Fixture.rule(), Fixture.rule()]))

        let result = CLICommand.run(arguments: Fixture.generateArguments, fileSystem: fileSystem)

        #expect(result == CLIResult(
            exitCode: 1,
            standardOutput: "",
            standardError: "Presets/safari.json:11: error: rule 55EAE72A-A7CB-4CEC-BCA0-04AC4848C231: the rule ID is also used by an earlier rule in this file.\n"
        ))
        #expect(fileSystem.writtenPaths == [])
    }

    @Test("generate-presets with a duplicate UUID in the previous file writes nothing and exits 1")
    func generatePresetsWithDuplicatePreviousUUIDWritesNothing() {
        let duplicatePrevious = "[\n  \(Fixture.rule(id: Fixture.previousRuleID)),\n  \(Fixture.rule(id: Fixture.previousRuleID))\n]\n"
        let fileSystem = Fixture.presetFolder(previous: duplicatePrevious)

        let result = CLICommand.run(arguments: Fixture.generateArguments, fileSystem: fileSystem)

        #expect(result == CLIResult(
            exitCode: 1,
            standardOutput: "",
            standardError: "Presets/previous/translated-v1.json:3: error: rule AE45FA48-FC91-411B-A270-A9E1CA61E4E8: the rule ID is also used by an earlier rule in this file.\n"
        ))
        #expect(fileSystem.writtenPaths == [])
    }

    @Test("generate-presets with a missing previous file exits 2")
    func generatePresetsWithMissingPreviousFileExitsTwo() {
        let fileSystem = Fixture.presetFolder()

        let arguments = ["generate-presets", "--presets", "Presets", "--previous", "Presets/previous/missing.json", "--output", "Build/PresetCatalog.generated.swift"]
        let result = CLICommand.run(arguments: arguments, fileSystem: fileSystem)

        #expect(result == CLIResult(exitCode: 2, standardOutput: "", standardError: "error: cannot read Presets/previous/missing.json: no such file\n"))
        #expect(fileSystem.writtenPaths == [])
    }

    @Test("generate-presets does not write when the content is the same")
    func generatePresetsDoesNotWriteSameContent() {
        let fileSystem = Fixture.presetFolder()

        let first = CLICommand.run(arguments: Fixture.generateArguments, fileSystem: fileSystem)
        let second = CLICommand.run(arguments: Fixture.generateArguments, fileSystem: fileSystem)

        #expect(first.exitCode == 0)
        #expect(second == CLIResult(exitCode: 0, standardOutput: "", standardError: ""))
        #expect(fileSystem.writtenPaths == ["Build/PresetCatalog.generated.swift"])
    }

    private static func expectedWriterSource() throws -> String {
        let catalog = PresetCatalogValidator.validate(
            presets: [
                PresetSourceFile(path: "Presets/notes.json", text: Fixture.notesPreset),
                PresetSourceFile(path: "Presets/safari.json", text: Fixture.preset())
            ],
            order: PresetSourceFile(path: "Presets/order.json", text: Fixture.order)
        )
        let previous = PresetCatalogValidator.validatePrevious(
            PresetSourceFile(path: "Presets/previous/translated-v1.json", text: Fixture.previous)
        )
        guard case .valid(let presets) = catalog, case .valid(let previousRules) = previous else {
            throw ExpectedSourceFault()
        }
        #expect(presets.map(\.id) == ["safari", "notes"])
        #expect(previousRules.map(\.id) == [UUID(uuidString: Fixture.previousRuleID)!])
        return PresetCatalogSwiftWriter.source(catalog: presets, previous: previousRules)
    }

    private struct ExpectedSourceFault: Error {}
}
