import Foundation
import Testing

@Suite("clearancekit-cli command")
struct CLICommandTests {
    private enum Fixture {
        static let safariRuleID = "55EAE72A-A7CB-4CEC-BCA0-04AC4848C231"
        static let previousRuleID = "AE45FA48-FC91-411B-A270-A9E1CA61E4E8"

        static let usage = """
            usage: clearancekit-cli validate <file>...
                   clearancekit-cli generate-presets --presets <dir> --previous <file> [--previous <file>]... --output <swift file>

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

        static let order = "[\"safari\"]\n"
        static func previousRule(id: String = previousRuleID, title: String = "Old Safari rule") -> String {
            #"{"id": "\#(id)", "title": "\#(title)", "applies": {"path": "/Users/*/Library/Safari"}, "evaluate": "DENY"}"#
        }
        static let previous = "[\n  \(previousRule())\n]\n"
        static let catalogPrevious = "[\n  \(previousRule(title: "Beta Safari rule"))\n]\n"
        static let notUTF8 = Data([0x7B, 0xFF, 0x7D])

        static let generateArguments = [
            "generate-presets",
            "--presets", "Presets",
            "--previous", "Presets/previous/translated-v1.json",
            "--previous", "Presets/previous/catalog-v1.json",
            "--output", "Build/PresetCatalog.generated.swift"
        ]

        static func presetFolder(
            previous: String = previous,
            safari: Data = Data(preset().utf8),
            includingOrder: Bool = true,
            unwritablePaths: Set<String> = []
        ) -> FakeCLIFileSystem {
            var files = [
                "Presets/safari.json": safari,
                "Presets/previous/translated-v1.json": Data(previous.utf8),
                "Presets/previous/catalog-v1.json": Data(catalogPrevious.utf8)
            ]
            if includingOrder { files["Presets/order.json"] = Data(order.utf8) }
            return FakeCLIFileSystem(
                contents: files,
                directories: ["Presets": ["order.json", "previous", "safari.json"]],
                unwritablePaths: unwritablePaths
            )
        }
    }

    private struct FakeReadError: LocalizedError {
        var errorDescription: String? { "no such file" }
    }

    private struct FakeWriteError: LocalizedError {
        var errorDescription: String? { "permission denied" }
    }

    // Like the real file system, a write of the same text leaves the file untouched and records no write.
    private final class FakeCLIFileSystem: CLIFileSystem {
        private(set) var contents: [String: Data]
        private let directories: [String: [String]]
        private let unwritablePaths: Set<String>
        private(set) var writtenPaths: [String] = []

        init(contents: [String: Data], directories: [String: [String]] = [:], unwritablePaths: Set<String> = []) {
            self.contents = contents
            self.directories = directories
            self.unwritablePaths = unwritablePaths
        }

        convenience init(files: [String: String]) {
            self.init(contents: files.mapValues { Data($0.utf8) })
        }

        func text(at path: String) -> String? {
            contents[path].flatMap { String(data: $0, encoding: .utf8) }
        }

        func read(_ path: String) throws -> Data {
            guard let data = contents[path] else { throw FakeReadError() }
            return data
        }

        func list(_ directory: String) throws -> [String] {
            guard let names = directories[directory] else { throw FakeReadError() }
            return names
        }

        func writeIfChanged(_ text: String, to path: String) throws {
            guard !unwritablePaths.contains(path) else { throw FakeWriteError() }
            let data = Data(text.utf8)
            guard contents[path] != data else { return }
            contents[path] = data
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

    @Test("generate-presets with no previous file exits 2 with usage")
    func generatePresetsWithNoPreviousFileExitsTwo() {
        let fileSystem = Fixture.presetFolder()

        let result = CLICommand.run(arguments: ["generate-presets", "--presets", "Presets", "--output", "Build/PresetCatalog.generated.swift"], fileSystem: fileSystem)

        #expect(result == CLIResult(exitCode: 2, standardOutput: "", standardError: Fixture.usage))
        #expect(fileSystem.writtenPaths == [])
    }

    @Test("generate-presets with a repeated presets option exits 2 with usage")
    func generatePresetsWithRepeatedPresetsOptionExitsTwo() {
        let fileSystem = Fixture.presetFolder()
        let arguments = Fixture.generateArguments + ["--presets", "Presets"]

        let result = CLICommand.run(arguments: arguments, fileSystem: fileSystem)

        #expect(result == CLIResult(exitCode: 2, standardOutput: "", standardError: Fixture.usage))
        #expect(fileSystem.writtenPaths == [])
    }

    @Test("generate-presets writes the writer source and exits 0")
    func generatePresetsWritesWriterSource() {
        let fileSystem = Fixture.presetFolder()

        let result = CLICommand.run(arguments: Fixture.generateArguments, fileSystem: fileSystem)

        #expect(result == CLIResult(exitCode: 0, standardOutput: "", standardError: ""))
        #expect(fileSystem.writtenPaths == ["Build/PresetCatalog.generated.swift"])
        #expect(fileSystem.text(at: "Build/PresetCatalog.generated.swift") == Self.expectedGeneratedSource)
    }

    @Test("generate-presets with a fault writes nothing and exits 1")
    func generatePresetsWithFaultWritesNothing() {
        let fileSystem = Fixture.presetFolder(safari: Data(Fixture.preset(rules: [Fixture.rule(), Fixture.rule()]).utf8))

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
        let duplicatePrevious = "[\n  \(Fixture.previousRule()),\n  \(Fixture.previousRule())\n]\n"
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

    @Test("validate of a file that is not UTF-8 exits 1")
    func validateOfNonUTF8FileExitsOne() {
        let fileSystem = FakeCLIFileSystem(contents: ["rules/latin1.json": Fixture.notUTF8])

        let result = CLICommand.run(arguments: ["validate", "rules/latin1.json"], fileSystem: fileSystem)

        #expect(result == CLIResult(exitCode: 1, standardOutput: "", standardError: "rules/latin1.json:1: error: the file is not UTF-8 text.\n"))
    }

    @Test("validate exits 2 when one file is unreadable and another fails")
    func validateExitsTwoWhenUnreadableAndFailed() {
        let fileSystem = FakeCLIFileSystem(contents: ["rules/latin1.json": Fixture.notUTF8])

        let result = CLICommand.run(arguments: ["validate", "rules/latin1.json", "rules/missing.json"], fileSystem: fileSystem)

        #expect(result == CLIResult(
            exitCode: 2,
            standardOutput: "",
            standardError: "rules/latin1.json:1: error: the file is not UTF-8 text.\nerror: cannot read rules/missing.json: no such file\n"
        ))
    }

    @Test("generate-presets with a preset file that is not UTF-8 writes nothing and exits 1")
    func generatePresetsWithNonUTF8PresetWritesNothing() {
        let fileSystem = Fixture.presetFolder(safari: Fixture.notUTF8)

        let result = CLICommand.run(arguments: Fixture.generateArguments, fileSystem: fileSystem)

        #expect(result == CLIResult(exitCode: 1, standardOutput: "", standardError: "Presets/safari.json:1: error: the file is not UTF-8 text.\n"))
        #expect(fileSystem.writtenPaths == [])
    }

    @Test("generate-presets with an unreadable presets folder exits 2")
    func generatePresetsWithUnreadablePresetsFolderExitsTwo() {
        let fileSystem = Fixture.presetFolder()

        let arguments = ["generate-presets", "--presets", "Missing", "--previous", "Presets/previous/translated-v1.json", "--output", "Build/PresetCatalog.generated.swift"]
        let result = CLICommand.run(arguments: arguments, fileSystem: fileSystem)

        #expect(result == CLIResult(exitCode: 2, standardOutput: "", standardError: "error: cannot read Missing: no such file\n"))
        #expect(fileSystem.writtenPaths == [])
    }

    @Test("generate-presets with a missing order.json exits 2")
    func generatePresetsWithMissingOrderExitsTwo() {
        let fileSystem = Fixture.presetFolder(includingOrder: false)

        let result = CLICommand.run(arguments: Fixture.generateArguments, fileSystem: fileSystem)

        #expect(result == CLIResult(exitCode: 2, standardOutput: "", standardError: "error: cannot read Presets/order.json: no such file\n"))
        #expect(fileSystem.writtenPaths == [])
    }

    @Test("generate-presets with a write failure exits 2")
    func generatePresetsWithWriteFailureExitsTwo() {
        let fileSystem = Fixture.presetFolder(unwritablePaths: ["Build/PresetCatalog.generated.swift"])

        let result = CLICommand.run(arguments: Fixture.generateArguments, fileSystem: fileSystem)

        #expect(result == CLIResult(exitCode: 2, standardOutput: "", standardError: "error: cannot write Build/PresetCatalog.generated.swift: permission denied\n"))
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

    private static let expectedGeneratedSource = """
        // Generated by clearancekit-cli generate-presets. Do not edit.

        import Foundation

        let builtInPresetCatalog: [PresetDefinition] = [
            PresetDefinition(
                id: "safari",
                appName: "Safari",
                appBundlePath: "/Applications/Safari.app",
                description: "Protects Safari data.",
                symbolName: nil,
                isExperimental: false,
                rules: [
                    CELRuleDefinition(
                        id: UUID(uuidString: "55EAE72A-A7CB-4CEC-BCA0-04AC4848C231")!,
                        title: "Protect Safari data",
                        ruleDescription: "Only Safari reads its data.",
                        mitreTechniqueIDs: [MITRETechniqueID("T1555")!],
                        appliesPath: "/Users/*/Library/Safari",
                        appliesCondition: nil,
                        evaluation: "process.signature in ['apple:com.apple.Safari'] ? ALLOW : DENY",
                        authorizationSessionDuration: 300.0,
                        doubleStarParentMatching: .allNestedDirectories,
                        tests: [
                            CELRuleTestCase(
                                name: "cat is denied",
                                event: CELRuleTestEvent(path: "/Users/a/Library/Safari/History.db", access: .read, operation: .open),
                                process: CELRuleTestProcess(path: "/bin/cat", teamID: "apple", signingID: "com.apple.cat", ancestors: []),
                                responsible: nil,
                                expected: .deny
                            ),
                            CELRuleTestCase(
                                name: "Safari is allowed",
                                event: CELRuleTestEvent(path: "/Users/a/Library/Safari/History.db", access: .read, operation: .open),
                                process: CELRuleTestProcess(path: "/Applications/Safari.app/Contents/MacOS/Safari", teamID: "apple", signingID: "com.apple.Safari", ancestors: []),
                                responsible: nil,
                                expected: .allow
                            ),
                        ]
                    ),
                ]
            ),
        ]

        let previousPresetRuleDefinitions: [UUID: [CELRuleDefinition]] = [
            UUID(uuidString: "AE45FA48-FC91-411B-A270-A9E1CA61E4E8")!: [
                CELRuleDefinition(
                    id: UUID(uuidString: "AE45FA48-FC91-411B-A270-A9E1CA61E4E8")!,
                    title: "Old Safari rule",
                    ruleDescription: "",
                    mitreTechniqueIDs: [],
                    appliesPath: "/Users/*/Library/Safari",
                    appliesCondition: nil,
                    evaluation: "DENY",
                    authorizationSessionDuration: 300.0,
                    doubleStarParentMatching: .allNestedDirectories,
                    tests: []
                ),
                CELRuleDefinition(
                    id: UUID(uuidString: "AE45FA48-FC91-411B-A270-A9E1CA61E4E8")!,
                    title: "Beta Safari rule",
                    ruleDescription: "",
                    mitreTechniqueIDs: [],
                    appliesPath: "/Users/*/Library/Safari",
                    appliesCondition: nil,
                    evaluation: "DENY",
                    authorizationSessionDuration: 300.0,
                    doubleStarParentMatching: .allNestedDirectories,
                    tests: []
                ),
            ],
        ]

        """
}
