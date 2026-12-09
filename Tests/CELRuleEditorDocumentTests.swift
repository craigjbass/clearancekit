//
//  CELRuleEditorDocumentTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("CEL rule editor document")
struct CELRuleEditorDocumentTests {
    private static let ruleID = UUID(uuidString: "B0267342-C6B1-4348-8412-C188DF765752")!

    private static let testCase = CELRuleTestCase(
        name: "Finder may write",
        event: CELRuleTestEvent(path: "/tmp/a.txt", access: .write, operation: .open),
        process: CELRuleTestProcess(
            path: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
            teamID: "apple",
            signingID: "com.apple.finder",
            ancestors: [CELRuleTestAncestor(path: "/sbin/launchd", teamID: "apple", signingID: "com.apple.xpc.launchd")]
        ),
        responsible: nil,
        expected: .deny
    )

    private static func definition(appliesCondition: String?, evaluation: String = "DENY", tests: [CELRuleTestCase] = []) -> CELRuleDefinition {
        CELRuleDefinition(
            id: ruleID,
            title: "Rule",
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: "/tmp/*",
            appliesCondition: appliesCondition,
            evaluation: evaluation,
            authorizationSessionDuration: 300,
            tests: tests
        )
    }

    private static func metadataText(_ definition: CELRuleDefinition) throws -> String {
        try CELRuleJSONCodec.encodeMetadata(definition).get()
    }

    @Test("split then join gives the same definition")
    func splitThenJoinGivesSameDefinition() throws {
        let definitions = [
            CELRuleTemplate.newRuleDefinition(id: Self.ruleID),
            Self.definition(appliesCondition: nil),
            Self.definition(appliesCondition: "access == WRITE", tests: [Self.testCase])
        ]

        for original in definitions {
            let document = try CELRuleEditorDocument.split(original).get()
            let joined = try CELRuleJSONCodec.decodeCompiled(
                metadata: document.metadataText,
                appliesWhen: document.appliesWhenText,
                evaluate: document.evaluateText
            ).get()

            #expect(joined.definition == original)
        }
    }

    @Test("a rule without a condition splits to an empty applies when text")
    func splitWithoutConditionHasEmptyAppliesWhen() throws {
        let document = try CELRuleEditorDocument.split(Self.definition(appliesCondition: nil)).get()

        #expect(document.appliesWhenText == "")
    }

    @Test("moving fills both CEL editors and removes both keys")
    func moveFillsBothEditors() throws {
        let full = try CELRuleJSONCodec.encode(Self.definition(appliesCondition: "true")).get()
        let document = CELRuleEditorDocument(metadataText: full, appliesWhenText: "", evaluateText: "")

        let moved = try #require(document.movingCELFieldsOutOfMetadata())

        #expect(moved.evaluateText == "DENY")
        #expect(moved.appliesWhenText == "true")
        #expect(moved.metadataText == (try Self.metadataText(Self.definition(appliesCondition: "true"))))
    }

    @Test("moving keeps a pasted tests key in the metadata")
    func moveKeepsPastedTests() throws {
        let withTests = Self.definition(appliesCondition: "true", tests: [Self.testCase])
        let full = try CELRuleJSONCodec.encode(withTests).get()
        let document = CELRuleEditorDocument(metadataText: full, appliesWhenText: "", evaluateText: "")

        let moved = try #require(document.movingCELFieldsOutOfMetadata())

        #expect(moved.metadataText == (try Self.metadataText(withTests)))
        #expect(moved.metadataText.contains("\"tests\""))
    }

    @Test("moving with only evaluate empties applies when")
    func moveWithOnlyEvaluateEmptiesAppliesWhen() throws {
        let metadata = """
        {"id": "\(Self.ruleID.uuidString)", "title": "Rule", "applies": {"path": "/tmp/*"}, "evaluate": "DENY"}
        """
        let document = CELRuleEditorDocument(metadataText: metadata, appliesWhenText: "access == WRITE", evaluateText: "")

        let moved = try #require(document.movingCELFieldsOutOfMetadata())

        #expect(moved.appliesWhenText == "")
        #expect(moved.evaluateText == "DENY")
    }

    @Test("moving with only applies when keeps evaluate")
    func moveWithOnlyAppliesWhenKeepsEvaluate() throws {
        let metadata = """
        {"id": "\(Self.ruleID.uuidString)", "title": "Rule", "applies": {"path": "/tmp/*", "when": "true"}}
        """
        let document = CELRuleEditorDocument(metadataText: metadata, appliesWhenText: "", evaluateText: "ALLOW")

        let moved = try #require(document.movingCELFieldsOutOfMetadata())

        #expect(moved.appliesWhenText == "true")
        #expect(moved.evaluateText == "ALLOW")
    }

    @Test("moving refuses an evaluate that is not a string")
    func moveRefusesNonStringEvaluate() {
        let metadata = """
        {"id": "\(Self.ruleID.uuidString)", "title": "Rule", "applies": {"path": "/tmp/*"}, "evaluate": 1}
        """
        let document = CELRuleEditorDocument(metadataText: metadata, appliesWhenText: "", evaluateText: "DENY")

        let outcome = CELRuleJSONCodec.decodeCompiled(metadata: metadata, appliesWhen: "", evaluate: "DENY")

        #expect(document.movingCELFieldsOutOfMetadata() == nil)
        guard case .failure(let error) = outcome else {
            Issue.record("expected a failure")
            return
        }
        #expect(error == .wrongType(path: "evaluate", expected: .string))
    }

    @Test("moving refuses metadata that is not an object")
    func moveRefusesNonObject() {
        let document = CELRuleEditorDocument(metadataText: "[]", appliesWhenText: "", evaluateText: "")

        #expect(document.movingCELFieldsOutOfMetadata() == nil)
    }

    @Test("moving refuses metadata with no CEL key")
    func moveRefusesMetadataWithoutCELKey() throws {
        let metadata = try Self.metadataText(Self.definition(appliesCondition: nil))
        let document = CELRuleEditorDocument(metadataText: metadata, appliesWhenText: "", evaluateText: "DENY")

        #expect(document.movingCELFieldsOutOfMetadata() == nil)
    }

    @Test("text and replace read and write one area")
    func textAndReplaceUseOneArea() {
        var document = CELRuleEditorDocument(metadataText: "m", appliesWhenText: "w", evaluateText: "e")

        document.replace(.appliesWhen, with: "changed")

        #expect(document.text(of: .metadata) == "m")
        #expect(document.text(of: .appliesWhen) == "changed")
        #expect(document.text(of: .evaluate) == "e")
    }
}
