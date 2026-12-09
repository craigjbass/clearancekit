import Foundation
import Testing

@Suite("CEL rule JSON codec join")
struct CELRuleJSONCodecJoinTests {
    private static let metadata = """
    {
      "id": "B0267342-C6B1-4348-8412-C188DF765752",
      "title": "Protect PAM configuration",
      "description": "Only Apple installers may change /etc/pam.d.",
      "mitre": ["T1556.003"],
      "applies": {
        "path": "/etc/pam.d"
      },
      "authorizationSessionSeconds": 300
    }
    """
    private static let appliesWhen = "access == WRITE"
    private static let evaluate = "process.signature in ['apple:com.apple.installer'] ? ALLOW : DENY"
    private static let minimalMetadata = "{\"id\": \"B0267342-C6B1-4348-8412-C188DF765752\", \"title\": \"T\", \"applies\": {\"path\": \"/etc\"}}"

    private enum Outcome: Equatable {
        case definition(CELRuleDefinition)
        case error(CELRuleJSONError)

        init(_ result: Result<CompiledCELRuleDocument, CELRuleJSONError>) {
            switch result {
            case .success(let document): self = .definition(document.definition)
            case .failure(let error): self = .error(error)
            }
        }
    }

    private static func splitDocument(_ text: String) throws -> (metadata: String, appliesWhen: String, evaluate: String) {
        var object = try #require(try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
        let evaluate = object.removeValue(forKey: "evaluate") as? String ?? ""
        var appliesWhen = ""
        if var applies = object["applies"] as? [String: Any] {
            appliesWhen = applies.removeValue(forKey: "when") as? String ?? ""
            object["applies"] = applies
        }
        let data = try JSONSerialization.data(withJSONObject: object)
        return (String(decoding: data, as: UTF8.self), appliesWhen, evaluate)
    }

    @Test("the join decodes metadata and both CEL texts into the full document definition")
    func joinDecodesMetadataAndCEL() throws {
        let joined = try CELRuleJSONCodec.decodeCompiled(metadata: Self.metadata, appliesWhen: Self.appliesWhen, evaluate: Self.evaluate).get()
        let full = try CELRuleJSONCodec.decode(CELRuleJSONCodecTests.specExample).get()
        #expect(joined.definition == full)
    }

    @Test("a whitespace-only applies.when means no condition")
    func whitespaceOnlyAppliesWhenMeansNoCondition() throws {
        let joined = try CELRuleJSONCodec.decodeCompiled(metadata: Self.metadata, appliesWhen: "  \n\t", evaluate: Self.evaluate).get()
        #expect(joined.definition.appliesCondition == nil)
    }

    @Test("a multi-line evaluate text is kept exactly")
    func multiLineCELIsKeptExactly() throws {
        let evaluate = "process.signature in ['apple:com.apple.installer']\n  ? ALLOW\n  : DENY"
        let joined = try CELRuleJSONCodec.decodeCompiled(metadata: Self.metadata, appliesWhen: "", evaluate: evaluate).get()
        #expect(joined.definition.evaluation == evaluate)
    }

    @Test("an evaluate key in the metadata fails")
    func evaluateInMetadataFails() {
        let text = "{\"id\": \"B0267342-C6B1-4348-8412-C188DF765752\", \"title\": \"T\", \"applies\": {\"path\": \"/etc\"}, \"evaluate\": \"ALLOW\"}"
        let result = CELRuleJSONCodec.decodeCompiled(metadata: text, appliesWhen: "", evaluate: "ALLOW")
        #expect(Outcome(result) == .error(.celFieldInMetadata(path: "evaluate")))
    }

    @Test("an applies.when key in the metadata fails")
    func appliesWhenInMetadataFails() {
        let text = "{\"id\": \"B0267342-C6B1-4348-8412-C188DF765752\", \"title\": \"T\", \"applies\": {\"path\": \"/etc\", \"when\": \"true\"}}"
        let result = CELRuleJSONCodec.decodeCompiled(metadata: text, appliesWhen: "", evaluate: "ALLOW")
        #expect(Outcome(result) == .error(.celFieldInMetadata(path: "applies.when")))
    }

    @Test("a non-string evaluate or applies.when in the metadata is a wrong type")
    func nonStringCELFieldInMetadataIsWrongType() {
        let evaluateText = "{\"id\": \"B0267342-C6B1-4348-8412-C188DF765752\", \"title\": \"T\", \"applies\": {\"path\": \"/etc\"}, \"evaluate\": 1}"
        let evaluateResult = CELRuleJSONCodec.decodeCompiled(metadata: evaluateText, appliesWhen: "", evaluate: "ALLOW")
        #expect(Outcome(evaluateResult) == .error(.wrongType(path: "evaluate", expected: .string)))
        let whenText = "{\"id\": \"B0267342-C6B1-4348-8412-C188DF765752\", \"title\": \"T\", \"applies\": {\"path\": \"/etc\", \"when\": 1}}"
        let whenResult = CELRuleJSONCodec.decodeCompiled(metadata: whenText, appliesWhen: "", evaluate: "ALLOW")
        #expect(Outcome(whenResult) == .error(.wrongType(path: "applies.when", expected: .string)))
    }

    @Test("a joined size over the limit fails")
    func joinedSizeOverLimitFails() {
        let metadataText = Self.minimalMetadata
        let remaining = 65_537 - metadataText.utf8.count
        let appliesWhen = String(repeating: "a", count: remaining / 2)
        let evaluate = String(repeating: "b", count: remaining - appliesWhen.utf8.count)
        let result = CELRuleJSONCodec.decodeCompiled(metadata: metadataText, appliesWhen: appliesWhen, evaluate: evaluate)
        #expect(Outcome(result) == .error(.invalidValue(path: "$", reason: "the document is larger than 65536 bytes")))
    }

    private static func evaluateText(givingJoinedByteCount byteCount: Int) throws -> String {
        let shortest = "ALLOW"
        let definition = try CELRuleJSONCodec.decodeCompiled(metadata: minimalMetadata, appliesWhen: "", evaluate: shortest).get().definition
        let joinedJSON = try CELRuleJSONCodec.encode(definition).get()
        return shortest + String(repeating: " ", count: byteCount - joinedJSON.utf8.count)
    }

    @Test("a joined document one byte over the limit fails, although the three texts fit in the limit")
    func joinedDocumentOverLimitFails() throws {
        let evaluate = try Self.evaluateText(givingJoinedByteCount: 65_537)
        #expect(Self.minimalMetadata.utf8.count + evaluate.utf8.count == 65_417)

        let result = CELRuleJSONCodec.decodeCompiled(metadata: Self.minimalMetadata, appliesWhen: "", evaluate: evaluate)

        #expect(Outcome(result) == .error(.invalidValue(path: "$", reason: "the document is larger than 65536 bytes")))
    }

    @Test("the JSON text of a join at the size limit decodes to the same definition")
    func joinedDocumentAtLimitDecodes() throws {
        let evaluate = try Self.evaluateText(givingJoinedByteCount: 65_536)
        let joined = try CELRuleJSONCodec.decodeCompiled(metadata: Self.minimalMetadata, appliesWhen: "", evaluate: evaluate).get().definition

        let joinedJSON = try CELRuleJSONCodec.encode(joined).get()

        #expect(joinedJSON.utf8.count == 65_536)
        #expect(Outcome(CELRuleJSONCodec.decodeCompiled(joinedJSON)) == .definition(joined))
    }

    @Test("a CEL error keeps the location the CEL compiler reports")
    func celErrorKeepsCELLocation() throws {
        let source = "ALLOW &&\n"
        guard case .failure(let expected) = CELCompiler.compile(source, expecting: .decision) else {
            Issue.record("expected the CEL compiler to fail")
            return
        }
        let result = CELRuleJSONCodec.decodeCompiled(metadata: Self.minimalMetadata, appliesWhen: "", evaluate: source)
        #expect(Outcome(result) == .error(.celError(field: "evaluate", expected)))
    }

    private static let parityDocuments: [String] = [
        CELRuleJSONCodecTests.specExample,
        "{\"id\": \"B0267342-C6B1-4348-8412-C188DF765752\", \"title\": \"T\", \"colour\": 1, \"applies\": {\"path\": \"/etc\"}, \"evaluate\": \"ALLOW\"}",
        "{\"id\": \"B0267342-C6B1-4348-8412-C188DF765752\", \"title\": \"T\", \"mitre\": [\"X1\"], \"applies\": {\"path\": \"/etc\"}, \"evaluate\": \"ALLOW\"}",
        "{\"id\": \"nope\", \"title\": \"T\", \"applies\": {\"path\": \"/etc\"}, \"evaluate\": \"ALLOW\"}",
        "{\"id\": \"B0267342-C6B1-4348-8412-C188DF765752\", \"applies\": {\"path\": \"/etc\"}, \"evaluate\": \"ALLOW\"}",
        "{\"id\": \"B0267342-C6B1-4348-8412-C188DF765752\", \"title\": \"T\", \"applies\": {\"path\": \"/etc\"}, \"evaluate\": \"ALLOW &&\"}",
        "{\"id\": \"B0267342-C6B1-4348-8412-C188DF765752\", \"title\": \"T\", \"applies\": {\"path\": \"/etc\", \"when\": \"1\"}, \"evaluate\": \"ALLOW\"}",
    ]

    @Test("the join gives the same outcome as the full document", arguments: parityDocuments)
    func parityWithFullDocument(document: String) throws {
        let parts = try Self.splitDocument(document)
        let joined = CELRuleJSONCodec.decodeCompiled(metadata: parts.metadata, appliesWhen: parts.appliesWhen, evaluate: parts.evaluate)
        #expect(Outcome(joined) == Outcome(CELRuleJSONCodec.decodeCompiled(document)))
    }

    @Test("a test case input gives the same outcome through the join as through the full document", arguments: CELRuleJSONCodecTests.testCaseInputs)
    func testCaseParityWithFullDocument(document: String) throws {
        let parts = try Self.splitDocument(document)
        let joined = CELRuleJSONCodec.decodeCompiled(metadata: parts.metadata, appliesWhen: parts.appliesWhen, evaluate: parts.evaluate)
        #expect(Outcome(joined) == Outcome(CELRuleJSONCodec.decodeCompiled(document)))
    }

    @Test("a duplicate key in a test case gives the same outcome as the full document")
    func testCaseDuplicateKeyParityWithFullDocument() {
        let tests = "\"tests\": [{\"event\": {\"path\": \"/etc/a\", \"path\": \"/etc/b\", \"access\": \"READ\", \"operation\": \"open\"}, \"process\": {\"path\": \"\", \"teamID\": \"\", \"signingID\": \"\"}, \"expect\": \"ALLOW\"}]"
        let metadata = "{\"id\": \"B0267342-C6B1-4348-8412-C188DF765752\", \"title\": \"T\", \"applies\": {\"path\": \"/etc\"}, \(tests)}"
        let full = "{\"id\": \"B0267342-C6B1-4348-8412-C188DF765752\", \"title\": \"T\", \"applies\": {\"path\": \"/etc\"}, \"evaluate\": \"ALLOW\", \(tests)}"
        let joined = CELRuleJSONCodec.decodeCompiled(metadata: metadata, appliesWhen: "", evaluate: "ALLOW")
        #expect(Outcome(joined) == .error(.duplicateKey(path: "tests[0].event.path")))
        #expect(Outcome(joined) == Outcome(CELRuleJSONCodec.decodeCompiled(full)))
    }

    @Test("a duplicate key gives the same outcome as the full document")
    func duplicateKeyParityWithFullDocument() {
        let duplicateTitle = "\"title\": \"T\", \"title\": \"U\""
        let metadata = "{\"id\": \"B0267342-C6B1-4348-8412-C188DF765752\", \(duplicateTitle), \"applies\": {\"path\": \"/etc\"}}"
        let full = "{\"id\": \"B0267342-C6B1-4348-8412-C188DF765752\", \(duplicateTitle), \"applies\": {\"path\": \"/etc\"}, \"evaluate\": \"ALLOW\"}"
        let joined = CELRuleJSONCodec.decodeCompiled(metadata: metadata, appliesWhen: "", evaluate: "ALLOW")
        #expect(Outcome(joined) == .error(.duplicateKey(path: "title")))
        #expect(Outcome(joined) == Outcome(CELRuleJSONCodec.decodeCompiled(full)))
    }

    @Test("metadata encoding has no CEL keys")
    func metadataEncodingHasNoCELKeys() throws {
        let definition = try CELRuleJSONCodec.decode(CELRuleJSONCodecTests.specExample).get()
        let expected = """
        {
          "applies" : {
            "path" : "/etc/pam.d"
          },
          "authorizationSessionSeconds" : 300,
          "description" : "Only Apple installers may change /etc/pam.d.",
          "id" : "B0267342-C6B1-4348-8412-C188DF765752",
          "mitre" : [
            "T1556.003"
          ],
          "title" : "Protect PAM configuration"
        }
        """
        #expect(try CELRuleJSONCodec.encodeMetadata(definition).get() == expected)
    }
}
