import Foundation
import Testing

@Suite("Preset catalog validator")
struct PresetCatalogValidatorTests {
    private enum Fixture {
        static let safariRuleID = "84E87950-263F-4B46-83B0-1F024E498AAB"
        static let notesRuleID = "B0A4AC01-0317-4A76-94CA-201F9618EA9D"
        static let writeOnlyRuleID = "B2462AC6-D144-4614-87AA-95BAE8134CBB"
        static let builtinStorageRuleID = "5DCEA92F-C4FB-4D5D-9E56-FD36D8F330DF"
        static let safariEvaluation = "process.signature in ['apple:com.apple.Safari'] ? ALLOW : DENY"

        static func testCase(
            name: String,
            processPath: String,
            signingID: String,
            access: String = "READ",
            expect: String
        ) -> String {
            #"{"name": "\#(name)", "event": {"path": "/Users/a/Library/Safari/History.db", "access": "\#(access)", "operation": "open"}, "process": {"path": "\#(processPath)", "teamID": "apple", "signingID": "\#(signingID)"}, "expect": "\#(expect)"}"#
        }

        static let catIsDenied = testCase(name: "cat is denied", processPath: "/bin/cat", signingID: "com.apple.cat", expect: "DENY")
        static let safariIsAllowed = testCase(
            name: "Safari is allowed",
            processPath: "/Applications/Safari.app/Contents/MacOS/Safari",
            signingID: "com.apple.Safari",
            expect: "ALLOW"
        )

        static func rule(
            id: String = safariRuleID,
            title: String = "Protect Safari data",
            description: String = "Only Safari reads its data.",
            mitre: String = #"["T1555"]"#,
            path: String = "/Users/*/Library/Safari",
            when: String? = nil,
            evaluate: String = safariEvaluation,
            tests: [String] = [catIsDenied, safariIsAllowed]
        ) -> String {
            let applies = when.map { #"{"path": "\#(path)", "when": "\#($0)"}"# } ?? #"{"path": "\#(path)"}"#
            return #"{"id": "\#(id)", "title": "\#(title)", "description": "\#(description)", "mitre": \#(mitre), "applies": \#(applies), "evaluate": "\#(evaluate)", "tests": [\#(tests.joined(separator: ", "))]}"#
        }

        static func preset(
            schemaVersion: String = "1",
            id: String = #""safari""#,
            appName: String = #""Safari""#,
            appBundlePath: String = #""/Applications/Safari.app""#,
            symbolName: String = "null",
            isExperimental: String = "false",
            omitting omittedKey: String? = nil,
            rules: [String] = [rule()]
        ) -> String {
            let members: [(key: String, value: String)] = [
                ("schemaVersion", schemaVersion),
                ("id", id),
                ("appName", appName),
                ("appBundlePath", appBundlePath),
                ("description", #""Protects Safari data.""#),
                ("symbolName", symbolName),
                ("isExperimental", isExperimental),
                ("rules", "[\n    \(rules.joined(separator: ",\n    "))\n  ]")
            ]
            let lines = members
                .filter { $0.key != omittedKey }
                .map { #"  "\#($0.key)": \#($0.value)"# }
            return "{\n\(lines.joined(separator: ",\n"))\n}\n"
        }

        static func safariFile(_ text: String = preset()) -> PresetSourceFile {
            PresetSourceFile(path: "Presets/safari.json", text: text)
        }

        static let notesFile = PresetSourceFile(
            path: "Presets/notes.json",
            text: preset(
                id: #""notes""#,
                appName: #""Notes""#,
                appBundlePath: "null",
                symbolName: #""note.text""#,
                isExperimental: "true",
                rules: [rule(id: notesRuleID, title: "Protect Notes data")]
            )
        )

        static func order(_ ids: [String]) -> PresetSourceFile {
            let entries = ids.map { "\"\($0)\"" }.joined(separator: ", ")
            return PresetSourceFile(path: "Presets/order.json", text: "[\(entries)]\n")
        }
    }

    private static func formattedPresetFindings(_ text: String) -> [String] {
        PresetCatalogValidator.validatePresetFile(Fixture.safariFile(text)).map(\.formatted)
    }

    private static func formattedCatalogFindings(_ presets: [PresetSourceFile], order: PresetSourceFile) -> [String] {
        guard case .invalid(let findings) = PresetCatalogValidator.validate(presets: presets, order: order) else { return [] }
        return findings.map(\.formatted)
    }

    private static func formattedPreviousFindings(_ files: [PresetSourceFile]) -> [String] {
        guard case .invalid(let findings) = PresetCatalogValidator.validatePrevious(files) else { return [] }
        return findings.map(\.formatted)
    }

    @Test("a JSON syntax fault names the file and line")
    func jsonSyntaxFaultNamesFileAndLine() {
        let text = Fixture.preset(id: "safari")

        #expect(Self.formattedPresetFindings(text) == [
            "Presets/safari.json:3: error: the JSON is not valid at column 9."
        ])
    }

    @Test("schemaVersion other than 1 is refused")
    func schemaVersionOtherThanOneIsRefused() {
        let text = Fixture.preset(schemaVersion: "2")

        #expect(Self.formattedPresetFindings(text) == [
            "Presets/safari.json:1: error: schemaVersion: expected 1, found 2."
        ])
    }

    @Test("a missing top-level key names line 1")
    func missingTopLevelKeyNamesLineOne() {
        let text = Fixture.preset(omitting: "appName")

        #expect(Self.formattedPresetFindings(text) == [
            "Presets/safari.json:1: error: appName: this field is required."
        ])
    }

    @Test("a wrong top-level value type is refused")
    func wrongTopLevelValueTypeIsRefused() {
        let text = Fixture.preset(isExperimental: #""no""#)

        #expect(Self.formattedPresetFindings(text) == [
            "Presets/safari.json:1: error: isExperimental: expected true or false."
        ])
    }

    @Test("an unknown top-level key is refused")
    func unknownTopLevelKeyIsRefused() {
        let text = Fixture.preset(appName: #""Safari", "colour": "blue""#)

        #expect(Self.formattedPresetFindings(text) == [
            "Presets/safari.json:1: error: colour: this key is not part of a preset."
        ])
    }

    @Test("a CEL compile error names the rule")
    func celCompileErrorNamesRule() {
        let text = Fixture.preset(rules: [Fixture.rule(evaluate: "ALLOW_ALL")])

        #expect(Self.formattedPresetFindings(text) == [
            "Presets/safari.json:10: error: rule 84E87950-263F-4B46-83B0-1F024E498AAB: evaluate, line 1, column 1: unknown name \u{201C}ALLOW_ALL\u{201D}."
        ])
    }

    @Test("an invalid applies.path is refused")
    func invalidAppliesPathIsRefused() {
        let text = Fixture.preset(rules: [Fixture.rule(path: "Users/*/Library/Safari")])

        #expect(Self.formattedPresetFindings(text) == [
            "Presets/safari.json:10: error: rule 84E87950-263F-4B46-83B0-1F024E498AAB: applies.path: notAbsolute."
        ])
    }

    @Test("a blank description is refused")
    func blankDescriptionIsRefused() {
        let text = Fixture.preset(rules: [Fixture.rule(description: "  ")])

        #expect(Self.formattedPresetFindings(text) == [
            "Presets/safari.json:10: error: rule 84E87950-263F-4B46-83B0-1F024E498AAB: description: the description is empty."
        ])
    }

    @Test("a blank title is refused")
    func blankTitleIsRefused() {
        let text = Fixture.preset(rules: [Fixture.rule(title: "  ")])

        #expect(Self.formattedPresetFindings(text) == [
            "Presets/safari.json:10: error: rule 84E87950-263F-4B46-83B0-1F024E498AAB: title: the title is empty."
        ])
    }

    @Test("an empty mitre list is refused")
    func emptyMitreListIsRefused() {
        let text = Fixture.preset(rules: [Fixture.rule(mitre: "[]")])

        #expect(Self.formattedPresetFindings(text) == [
            "Presets/safari.json:10: error: rule 84E87950-263F-4B46-83B0-1F024E498AAB: mitre: the rule names no MITRE ATT&CK technique."
        ])
    }

    @Test("an unknown MITRE ID is refused")
    func unknownMitreIDIsRefused() {
        let text = Fixture.preset(rules: [Fixture.rule(mitre: #"["T1555", "T9999"]"#)])

        #expect(Self.formattedPresetFindings(text) == [
            "Presets/safari.json:10: error: rule 84E87950-263F-4B46-83B0-1F024E498AAB: mitre: T9999 is not in the MITRE ATT&CK catalog."
        ])
    }

    @Test("a deprecated MITRE ID is refused")
    func deprecatedMitreIDIsRefused() {
        let text = Fixture.preset(rules: [Fixture.rule(mitre: #"["T1026"]"#)])

        #expect(Self.formattedPresetFindings(text) == [
            "Presets/safari.json:10: error: rule 84E87950-263F-4B46-83B0-1F024E498AAB: mitre: T1026 is deprecated in MITRE ATT&CK."
        ])
    }

    @Test("a revoked MITRE ID is refused")
    func revokedMitreIDIsRefused() {
        let text = Fixture.preset(rules: [Fixture.rule(mitre: #"["T1002"]"#)])

        #expect(Self.formattedPresetFindings(text) == [
            "Presets/safari.json:10: error: rule 84E87950-263F-4B46-83B0-1F024E498AAB: mitre: T1002 is revoked in MITRE ATT&CK."
        ])
    }

    @Test("a rule with no deny test is refused")
    func ruleWithNoDenyTestIsRefused() {
        let text = Fixture.preset(rules: [Fixture.rule(tests: [Fixture.safariIsAllowed])])

        #expect(Self.formattedPresetFindings(text) == [
            "Presets/safari.json:10: error: rule 84E87950-263F-4B46-83B0-1F024E498AAB: tests: no test case expects DENY."
        ])
    }

    @Test("a rule with only deny tests is refused")
    func ruleWithOnlyDenyTestsIsRefused() {
        let text = Fixture.preset(rules: [Fixture.rule(tests: [Fixture.catIsDenied])])

        #expect(Self.formattedPresetFindings(text) == [
            "Presets/safari.json:10: error: rule 84E87950-263F-4B46-83B0-1F024E498AAB: tests: no test case expects ALLOW or NOT_APPLICABLE."
        ])
    }

    @Test("a failed test case names the case")
    func failedTestCaseNamesCase() {
        let wrongExpectation = Fixture.testCase(
            name: "Safari is not applicable",
            processPath: "/Applications/Safari.app/Contents/MacOS/Safari",
            signingID: "com.apple.Safari",
            expect: "NOT_APPLICABLE"
        )
        let text = Fixture.preset(rules: [Fixture.rule(tests: [Fixture.catIsDenied, wrongExpectation])])

        #expect(Self.formattedPresetFindings(text) == [
            "Presets/safari.json:10: error: rule 84E87950-263F-4B46-83B0-1F024E498AAB: Safari is not applicable: expected NOT_APPLICABLE, got ALLOW."
        ])
    }

    @Test("a rule file with a failed test names the rule on line 1")
    func ruleFileWithFailedTestNamesRule() {
        let wrongExpectation = Fixture.testCase(name: "cat is allowed", processPath: "/bin/cat", signingID: "com.apple.cat", expect: "ALLOW")
        let file = PresetSourceFile(
            path: "rules/safari.json",
            text: Fixture.rule(tests: [Fixture.catIsDenied, Fixture.safariIsAllowed, wrongExpectation])
        )

        #expect(PresetCatalogValidator.validateRuleFile(file).map(\.formatted) == [
            "rules/safari.json:1: error: rule 84E87950-263F-4B46-83B0-1F024E498AAB: cat is allowed: expected ALLOW, got DENY."
        ])
    }

    @Test("a rule file with a JSON syntax fault names the line")
    func ruleFileWithSyntaxFaultNamesLine() {
        let file = PresetSourceFile(path: "rules/broken.json", text: "{\n  \"id\": ?\n}\n")

        #expect(PresetCatalogValidator.validateRuleFile(file).map(\.formatted) == [
            "rules/broken.json:2: error: the JSON is not valid at column 9."
        ])
    }

    @Test("a duplicate JSON key inside a rule is refused")
    func duplicateJSONKeyInsideRuleIsRefused() {
        let rule = Fixture.rule().replacingOccurrences(of: #""tests": ["#, with: #""evaluate": "ALLOW", "tests": ["#)
        let text = Fixture.preset(rules: [rule])

        #expect(Self.formattedPresetFindings(text) == [
            "Presets/safari.json:1: error: rules[0].evaluate: this key appears more than once."
        ])
    }

    @Test("a previous file decodes to its rules in file order")
    func previousFileDecodesInOrder() {
        let previous = PresetSourceFile(
            path: "Presets/previous/translated-v1.json",
            text: "[\n  \(Fixture.rule(id: Fixture.notesRuleID)),\n  \(Fixture.rule())\n]\n"
        )

        let validation = PresetCatalogValidator.validatePrevious([previous])

        guard case .valid(let definitions) = validation else {
            Issue.record("expected valid previous rules, got \(validation)")
            return
        }
        #expect(definitions.map(\.id) == [UUID(uuidString: Fixture.notesRuleID)!, UUID(uuidString: Fixture.safariRuleID)!])
    }

    @Test("a duplicate rule UUID in the previous file is refused")
    func duplicateRuleUUIDInPreviousFileIsRefused() {
        let previous = PresetSourceFile(
            path: "Presets/previous/translated-v1.json",
            text: "[\n  \(Fixture.rule()),\n  \(Fixture.rule(title: "Protect Safari data again"))\n]\n"
        )

        #expect(Self.formattedPreviousFindings([previous]) == [
            "Presets/previous/translated-v1.json:3: error: rule 84E87950-263F-4B46-83B0-1F024E498AAB: the rule ID is also used by an earlier rule in this file."
        ])
    }

    @Test("the same rule UUID in two previous files is valid and keeps both versions in file order")
    func sameRuleUUIDInTwoPreviousFilesIsValid() {
        let translated = PresetSourceFile(
            path: "Presets/previous/translated-v1.json",
            text: "[\n  \(Fixture.rule(title: "Old Safari rule"))\n]\n"
        )
        let catalog = PresetSourceFile(
            path: "Presets/previous/catalog-v1.json",
            text: "[\n  \(Fixture.rule())\n]\n"
        )

        let validation = PresetCatalogValidator.validatePrevious([translated, catalog])

        guard case .valid(let definitions) = validation else {
            Issue.record("expected valid previous rules, got \(validation)")
            return
        }
        #expect(definitions.map(\.id) == [UUID(uuidString: Fixture.safariRuleID)!, UUID(uuidString: Fixture.safariRuleID)!])
        #expect(definitions.map(\.title) == ["Old Safari rule", "Protect Safari data"])
    }

    @Test("a duplicate rule UUID inside the second previous file is refused")
    func duplicateRuleUUIDInsideSecondPreviousFileIsRefused() {
        let translated = PresetSourceFile(
            path: "Presets/previous/translated-v1.json",
            text: "[\n  \(Fixture.rule())\n]\n"
        )
        let catalog = PresetSourceFile(
            path: "Presets/previous/catalog-v1.json",
            text: "[\n  \(Fixture.rule()),\n  \(Fixture.rule(title: "Protect Safari data again"))\n]\n"
        )

        #expect(Self.formattedPreviousFindings([translated, catalog]) == [
            "Presets/previous/catalog-v1.json:3: error: rule 84E87950-263F-4B46-83B0-1F024E498AAB: the rule ID is also used by an earlier rule in this file."
        ])
    }

    @Test("a previous rule that does not decode is refused")
    func previousRuleThatDoesNotDecodeIsRefused() {
        let previous = PresetSourceFile(
            path: "Presets/previous/translated-v1.json",
            text: "[\n  \(Fixture.rule(evaluate: "ALLOW_ALL"))\n]\n"
        )

        #expect(Self.formattedPreviousFindings([previous]) == [
            "Presets/previous/translated-v1.json:2: error: rule 84E87950-263F-4B46-83B0-1F024E498AAB: evaluate, line 1, column 1: unknown name \u{201C}ALLOW_ALL\u{201D}."
        ])
    }

    @Test("a previous file that is not a list is refused")
    func previousFileThatIsNotListIsRefused() {
        let previous = PresetSourceFile(path: "Presets/previous/translated-v1.json", text: "{}\n")

        #expect(Self.formattedPreviousFindings([previous]) == [
            "Presets/previous/translated-v1.json:1: error: the previous file must be a JSON list of rules."
        ])
    }

    @Test("a duplicate rule UUID inside one preset file is refused")
    func duplicateRuleUUIDInsideOneFileIsRefused() {
        let text = Fixture.preset(rules: [Fixture.rule(), Fixture.rule(title: "Protect Safari data again")])

        #expect(Self.formattedPresetFindings(text) == [
            "Presets/safari.json:11: error: rule 84E87950-263F-4B46-83B0-1F024E498AAB: the rule ID is also used by an earlier rule in this file."
        ])
    }

    @Test("a duplicate rule UUID across presets is refused")
    func duplicateRuleUUIDAcrossPresetsIsRefused() {
        let notes = PresetSourceFile(
            path: "Presets/notes.json",
            text: Fixture.preset(id: #""notes""#, appName: #""Notes""#, rules: [Fixture.rule()])
        )

        #expect(Self.formattedCatalogFindings([Fixture.safariFile(), notes], order: Fixture.order(["safari", "notes"])) == [
            "Presets/notes.json:10: error: rule 84E87950-263F-4B46-83B0-1F024E498AAB: the rule ID is also used in Presets/safari.json."
        ])
    }

    @Test("a builtin rule UUID is refused")
    func builtinRuleUUIDIsRefused() {
        let text = Fixture.preset(rules: [Fixture.rule(id: Fixture.builtinStorageRuleID)])

        #expect(Self.formattedPresetFindings(text) == [
            "Presets/safari.json:10: error: rule 5DCEA92F-C4FB-4D5D-9E56-FD36D8F330DF: the rule ID belongs to a built-in rule."
        ])
    }

    @Test("a duplicate preset id is refused")
    func duplicatePresetIDIsRefused() {
        let copy = PresetSourceFile(
            path: "Presets/copy.json",
            text: Fixture.preset(rules: [Fixture.rule(id: Fixture.notesRuleID)])
        )

        #expect(Self.formattedCatalogFindings([Fixture.safariFile(), copy], order: Fixture.order(["safari"])) == [
            "Presets/copy.json:1: error: preset id \"safari\" is also used in Presets/safari.json."
        ])
    }

    @Test("order.json missing a preset is refused")
    func orderMissingPresetIsRefused() {
        #expect(Self.formattedCatalogFindings([Fixture.safariFile(), Fixture.notesFile], order: Fixture.order(["safari"])) == [
            "Presets/order.json:1: error: preset \"notes\" is not listed."
        ])
    }

    @Test("order.json naming an unknown preset is refused")
    func orderNamingUnknownPresetIsRefused() {
        #expect(Self.formattedCatalogFindings([Fixture.safariFile()], order: Fixture.order(["safari", "ghost"])) == [
            "Presets/order.json:1: error: preset \"ghost\" has no preset file."
        ])
    }

    @Test("order.json naming a preset twice is refused")
    func orderNamingPresetTwiceIsRefused() {
        #expect(Self.formattedCatalogFindings([Fixture.safariFile()], order: Fixture.order(["safari", "safari"])) == [
            "Presets/order.json:1: error: preset \"safari\" is listed more than once."
        ])
    }

    @Test("order.json that is not a list of IDs is refused")
    func orderThatIsNotListIsRefused() {
        let order = PresetSourceFile(path: "Presets/order.json", text: "{\"safari\": 1}\n")

        #expect(Self.formattedCatalogFindings([Fixture.safariFile()], order: order) == [
            "Presets/order.json:1: error: the order list must be a JSON list of preset IDs."
        ])
    }

    @Test("all findings are reported, not only the first")
    func allFindingsAreReported() {
        let safari = Fixture.safariFile(Fixture.preset(rules: [Fixture.rule(description: "", mitre: #"["T9999"]"#)]))

        #expect(Self.formattedCatalogFindings([safari, Fixture.notesFile], order: Fixture.order(["safari"])) == [
            "Presets/safari.json:10: error: rule 84E87950-263F-4B46-83B0-1F024E498AAB: description: the description is empty.",
            "Presets/safari.json:10: error: rule 84E87950-263F-4B46-83B0-1F024E498AAB: mitre: T9999 is not in the MITRE ATT&CK catalog.",
            "Presets/order.json:1: error: preset \"notes\" is not listed."
        ])
    }

    @Test("a valid catalog returns presets in order.json order")
    func validCatalogReturnsPresetsInOrder() throws {
        let validation = PresetCatalogValidator.validate(
            presets: [Fixture.safariFile(), Fixture.notesFile],
            order: Fixture.order(["notes", "safari"])
        )

        guard case .valid(let presets) = validation else {
            Issue.record("expected a valid catalog, got \(validation)")
            return
        }
        #expect(presets.map(\.id) == ["notes", "safari"])
        let notes = try #require(presets.first)
        #expect(notes.appName == "Notes")
        #expect(notes.appBundlePath == nil)
        #expect(notes.description == "Protects Safari data.")
        #expect(notes.symbolName == "note.text")
        #expect(notes.isExperimental == true)
        #expect(notes.rules.map(\.id) == [UUID(uuidString: Fixture.notesRuleID)!])
        let safari = try #require(presets.last)
        #expect(safari.appBundlePath == "/Applications/Safari.app")
        #expect(safari.symbolName == nil)
        #expect(safari.isExperimental == false)
    }

    @Test("a write-only rule with a notApplicable read test passes")
    func writeOnlyRuleWithNotApplicableReadTestPasses() {
        let writeDenied = Fixture.testCase(name: "cat write is denied", processPath: "/bin/cat", signingID: "com.apple.cat", access: "WRITE", expect: "DENY")
        let readNotApplicable = Fixture.testCase(name: "cat read is not applicable", processPath: "/bin/cat", signingID: "com.apple.cat", expect: "NOT_APPLICABLE")
        let writeOnly = Fixture.rule(
            id: Fixture.writeOnlyRuleID,
            when: "access == WRITE",
            evaluate: "DENY",
            tests: [writeDenied, readNotApplicable]
        )

        #expect(Self.formattedPresetFindings(Fixture.preset(rules: [writeOnly])) == [])
    }
}
