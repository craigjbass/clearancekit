import Foundation
import Testing

@Suite("CEL rule JSON codec")
struct CELRuleJSONCodecTests {
    static let specExample = """
    {
      "id": "B0267342-C6B1-4348-8412-C188DF765752",
      "title": "Protect PAM configuration",
      "description": "Only Apple installers may change /etc/pam.d.",
      "mitre": ["T1556.003"],
      "applies": {
        "path": "/etc/pam.d",
        "when": "access == WRITE"
      },
      "evaluate": "process.signature in ['apple:com.apple.installer'] ? ALLOW : DENY",
      "authorizationSessionSeconds": 300
    }
    """

    private static func document(
        id: String = "\"B0267342-C6B1-4348-8412-C188DF765752\"",
        title: String = "\"T\"",
        extraTopLevel: String = "",
        mitre: String = "[]",
        path: String = "\"/etc\"",
        applies: String? = nil,
        evaluate: String = "\"ALLOW\"",
        seconds: String = "300"
    ) -> String {
        let appliesBody = applies ?? "{\"path\": \(path)}"
        return "{\"id\": \(id), \"title\": \(title), \"mitre\": \(mitre), \"applies\": \(appliesBody), \"evaluate\": \(evaluate), \"authorizationSessionSeconds\": \(seconds)\(extraTopLevel)}"
    }

    private static func failure(_ text: String) -> CELRuleJSONError? {
        guard case .failure(let error) = CELRuleJSONCodec.decode(text) else { return nil }
        return error
    }

    @Test("decodes the spec example")
    func decodesSpecExample() throws {
        let definition = try CELRuleJSONCodec.decode(Self.specExample).get()
        #expect(definition.id == UUID(uuidString: "B0267342-C6B1-4348-8412-C188DF765752"))
        #expect(definition.title == "Protect PAM configuration")
        #expect(definition.ruleDescription == "Only Apple installers may change /etc/pam.d.")
        #expect(definition.mitreTechniqueIDs == [MITRETechniqueID("T1556.003")!])
        #expect(definition.appliesPath == "/etc/pam.d")
        #expect(definition.appliesCondition == "access == WRITE")
        #expect(definition.authorizationSessionDuration == 300)
    }

    @Test("optional fields take their defaults")
    func optionalDefaults() throws {
        let text = "{\"id\": \"B0267342-C6B1-4348-8412-C188DF765752\", \"title\": \"T\", \"applies\": {\"path\": \"/etc\"}, \"evaluate\": \"ALLOW\"}"
        let definition = try CELRuleJSONCodec.decode(text).get()
        #expect(definition.ruleDescription == "")
        #expect(definition.mitreTechniqueIDs.isEmpty)
        #expect(definition.appliesCondition == nil)
        #expect(definition.authorizationSessionDuration == 300)
    }

    @Test("single-quoted CEL strings decode and compile")
    func singleQuotedStrings() {
        let result = CELRuleJSONCodec.decode(Self.specExample)
        #expect((try? result.get())?.evaluation == "process.signature in ['apple:com.apple.installer'] ? ALLOW : DENY")
    }

    @Test("round trip encode then decode is equal")
    func roundTrip() throws {
        let withWhen = try CELRuleJSONCodec.decode(Self.specExample).get()
        #expect(try CELRuleJSONCodec.decode(CELRuleJSONCodec.encode(withWhen).get()).get() == withWhen)
        let withoutWhen = try CELRuleJSONCodec.decode(Self.document()).get()
        #expect(try CELRuleJSONCodec.decode(CELRuleJSONCodec.encode(withoutWhen).get()).get() == withoutWhen)
    }

    @Test("encode sorts keys, does not escape slashes and omits a missing when")
    func encodeFormat() throws {
        let withWhen = try CELRuleJSONCodec.decode(Self.specExample).get()
        let text = try CELRuleJSONCodec.encode(withWhen).get()
        #expect(text.contains("\"/etc/pam.d\""))
        #expect(!text.contains("\\/"))
        let order = ["applies", "authorizationSessionSeconds", "description", "evaluate", "id", "mitre", "title"]
        let positions = order.map { text.range(of: "\"\($0)\"")!.lowerBound }
        #expect(positions == positions.sorted())
        let withoutWhen = try CELRuleJSONCodec.decode(Self.document()).get()
        #expect(try !CELRuleJSONCodec.encode(withoutWhen).get().contains("\"when\""))
    }

    @Test("encode returns a typed error for a session length that is not finite or not positive", arguments: [Double.infinity, -Double.infinity, Double.nan, 0, -1])
    func encodeRejectsInvalidDuration(seconds: Double) throws {
        let valid = try CELRuleJSONCodec.decode(Self.specExample).get()
        let definition = CELRuleDefinition(
            id: valid.id,
            title: valid.title,
            ruleDescription: valid.ruleDescription,
            mitreTechniqueIDs: valid.mitreTechniqueIDs,
            appliesPath: valid.appliesPath,
            appliesCondition: valid.appliesCondition,
            evaluation: valid.evaluation,
            authorizationSessionDuration: seconds,
            tests: []
        )
        guard case .failure(.invalidValue(let path, _)) = CELRuleJSONCodec.encode(definition) else {
            Issue.record("expected invalid value")
            return
        }
        #expect(path == "authorizationSessionSeconds")
    }

    @Test("reports syntax errors with line and column")
    func syntaxErrors() {
        guard case .syntax(let line, let column, let message) = Self.failure("{\n  \"id\": }") else {
            Issue.record("expected syntax error")
            return
        }
        #expect(line == 2)
        #expect(column == 9)
        #expect(!message.isEmpty)
    }

    @Test("rejects an unknown key at the top and inside applies")
    func unknownKeys() {
        #expect(Self.failure(Self.document(extraTopLevel: ", \"colour\": 1")) == .unknownKey(path: "colour"))
        #expect(Self.failure(Self.document(applies: "{\"path\": \"/etc\", \"glob\": 1}")) == .unknownKey(path: "applies.glob"))
    }

    @Test("rejects duplicate keys, including nested and escaped spellings")
    func duplicateKeys() {
        #expect(Self.failure(Self.document(extraTopLevel: ", \"title\": \"U\"")) == .duplicateKey(path: "title"))
        #expect(Self.failure(Self.document(applies: "{\"path\": \"/etc\", \"path\": \"/usr\"}")) == .duplicateKey(path: "applies.path"))
        #expect(Self.failure(Self.document(extraTopLevel: ", \"\\u0074itle\": \"U\"")) == .duplicateKey(path: "title"))
    }

    @Test("ignores key text inside strings")
    func keyTextInsideStrings() {
        let text = Self.document(title: "\"\\\"title\\\": {\\\"title\\\": 1, \\\"title\\\": 2}\"")
        #expect(Self.failure(text) == nil)
    }

    @Test("the same key name in a sibling object is an unknown key, not a duplicate")
    func sameKeyInSiblingObjects() {
        let text = Self.document(applies: "{\"path\": \"/etc\", \"title\": 1}")
        #expect(Self.failure(text) == .unknownKey(path: "applies.title"))
    }

    @Test("accepts a document of exactly the size limit and rejects one byte more")
    func documentSizeLimit() {
        let limit = 65_536
        let padding = limit - Self.document(title: "\"\"").utf8.count
        let atLimit = Self.document(title: "\"\(String(repeating: "a", count: padding))\"")
        #expect(atLimit.utf8.count == limit)
        #expect(Self.failure(atLimit) == nil)
        let overLimit = Self.document(title: "\"\(String(repeating: "a", count: padding + 1))\"")
        guard case .invalidValue(let path, _) = Self.failure(overLimit) else {
            Issue.record("expected invalid value")
            return
        }
        #expect(path == "$")
    }

    @Test("reports each missing required field", arguments: ["id", "title", "applies", "applies.path", "evaluate"])
    func missingFields(field: String) throws {
        var object: [String: Any] = [
            "id": "B0267342-C6B1-4348-8412-C188DF765752",
            "title": "T",
            "applies": ["path": "/etc"],
            "evaluate": "ALLOW"
        ]
        if field == "applies.path" {
            object["applies"] = [String: Any]()
        } else {
            object[field] = nil
        }
        let text = String(decoding: try JSONSerialization.data(withJSONObject: object), as: UTF8.self)
        #expect(Self.failure(text) == .missingField(path: field))
    }

    @Test("reports wrong JSON types")
    func wrongTypes() {
        #expect(Self.failure(Self.document(seconds: "true")) == .wrongType(path: "authorizationSessionSeconds", expected: .number))
        #expect(Self.failure(Self.document(title: "1")) == .wrongType(path: "title", expected: .string))
        #expect(Self.failure(Self.document(mitre: "\"T1556\"")) == .wrongType(path: "mitre", expected: .array))
        #expect(Self.failure(Self.document(applies: "[]")) == .wrongType(path: "applies", expected: .object))
        #expect(Self.failure(Self.document(mitre: "[1]")) == .wrongType(path: "mitre[0]", expected: .string))
    }

    @Test("rejects an invalid MITRE ID with its index")
    func invalidMitre() {
        guard case .invalidValue(let path, _) = Self.failure(Self.document(mitre: "[\"T1556\", \"X1\"]")) else {
            Issue.record("expected invalid value")
            return
        }
        #expect(path == "mitre[1]")
    }

    @Test("rejects an empty title, a bad UUID and a session length of zero or less")
    func invalidScalars() {
        let paths = [
            (Self.document(title: "\"\""), "title"),
            (Self.document(id: "\"nope\""), "id"),
            (Self.document(seconds: "0"), "authorizationSessionSeconds"),
            (Self.document(seconds: "-5"), "authorizationSessionSeconds")
        ]
        for (text, expected) in paths {
            guard case .invalidValue(let path, _) = Self.failure(text) else {
                Issue.record("expected invalid value for \(expected)")
                continue
            }
            #expect(path == expected)
        }
    }

    @Test("reports path errors on applies.path")
    func invalidPath() {
        guard case .invalidValue(let path, _) = Self.failure(Self.document(path: "\"etc\"")) else {
            Issue.record("expected invalid value")
            return
        }
        #expect(path == "applies.path")
    }

    @Test("accepts one trailing slash in applies.path")
    func trailingSlash() {
        #expect(Self.failure(Self.document(path: "\"/etc/\"")) == nil)
    }

    @Test("reports CEL errors with their field")
    func celErrors() {
        let whenText = Self.document(applies: "{\"path\": \"/etc\", \"when\": \"access ==\"}")
        guard case .celError(let whenField, _) = Self.failure(whenText) else {
            Issue.record("expected CEL error")
            return
        }
        #expect(whenField == "applies.when")
        #expect(Self.failure(Self.document(evaluate: "\"true\"")) == .celError(field: "evaluate", .wrongResultType(expected: .decision, found: .bool)))
    }
}
