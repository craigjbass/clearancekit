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

    private static let stopAtDoubleStarDefinition = CELRuleDefinition(
        id: UUID(uuidString: "B0267342-C6B1-4348-8412-C188DF765752")!,
        title: "/private/var/folders/**/NSCreateObjectFileImageFromMemory-*",
        ruleDescription: "",
        mitreTechniqueIDs: [],
        appliesPath: "/private/var/folders/**/NSCreateObjectFileImageFromMemory-*",
        appliesCondition: "access == WRITE",
        evaluation: "DENY",
        authorizationSessionDuration: 300,
        doubleStarParentMatching: .stopAtDoubleStar,
        tests: []
    )

    @Test("a stopAtDoubleStar rule round-trips through the editor JSON and the split editor document")
    func stopAtDoubleStarRoundTrips() throws {
        let definition = Self.stopAtDoubleStarDefinition
        let text = try CELRuleJSONCodec.encode(definition).get()
        let metadata = try CELRuleJSONCodec.encodeMetadata(definition).get()

        #expect(text.contains("\"doubleStarParentMatching\" : \"stop_at_double_star\""))
        #expect(try CELRuleJSONCodec.decode(text).get() == definition)
        #expect(try CELRuleJSONCodec.decodeCompiled(metadata: metadata, appliesWhen: "access == WRITE", evaluate: "DENY").get().definition == definition)
    }

    @Test("an allNestedDirectories rule writes no doubleStarParentMatching key")
    func allNestedDirectoriesWritesNoKey() throws {
        let definition = try CELRuleJSONCodec.decode(Self.specExample).get()

        #expect(definition.doubleStarParentMatching == .allNestedDirectories)
        #expect(try !CELRuleJSONCodec.encode(definition).get().contains("doubleStarParentMatching"))
        #expect(try !CELRuleJSONCodec.encodeMetadata(definition).get().contains("doubleStarParentMatching"))
    }

    @Test("doubleStarParentMatching accepts all_nested_directories and rejects other text")
    func doubleStarParentMatchingValues() throws {
        let allNested = try CELRuleJSONCodec.decode(Self.document(extraTopLevel: ", \"doubleStarParentMatching\": \"all_nested_directories\"")).get()

        #expect(allNested.doubleStarParentMatching == .allNestedDirectories)
        guard case .invalidValue(let path, _)? = Self.failure(Self.document(extraTopLevel: ", \"doubleStarParentMatching\": \"stop\"")) else {
            Issue.record("expected an invalid value")
            return
        }
        #expect(path == "doubleStarParentMatching")
        #expect(Self.failure(Self.document(extraTopLevel: ", \"doubleStarParentMatching\": 1")) == .wrongType(path: "doubleStarParentMatching", expected: .string))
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

    // The MDM parser skips a rule with an empty title, so an exported rule
    // with a blank title would be lost on every managed Mac.
    @Test("rejects a title that holds only white space", arguments: ["\"   \"", "\"\\t\\n\""])
    func rejectsWhiteSpaceTitle(title: String) {
        #expect(Self.failure(Self.document(title: title)) == .invalidValue(path: "title", reason: "the title is empty"))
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

    // MARK: Test cases

    static func event(path: String? = "\"/etc/pam.d/sudo\"", access: String? = "\"WRITE\"", operation: String? = "\"open\"", extra: String = "") -> String {
        object([("path", path), ("access", access), ("operation", operation)], extra: extra)
    }

    static func process(
        path: String? = "\"/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder\"",
        teamID: String? = "\"apple\"",
        signingID: String? = "\"com.apple.finder\"",
        ancestors: String? = nil,
        extra: String = ""
    ) -> String {
        object([("path", path), ("teamID", teamID), ("signingID", signingID), ("ancestors", ancestors)], extra: extra)
    }

    static func testCase(
        name: String? = "\"Finder may write\"",
        event: String? = Self.event(),
        process: String? = Self.process(),
        responsible: String? = nil,
        expect: String? = "\"ALLOW\"",
        extra: String = ""
    ) -> String {
        object([("name", name), ("event", event), ("process", process), ("responsible", responsible), ("expect", expect)], extra: extra)
    }

    static func withTests(_ tests: String) -> String {
        document(extraTopLevel: ", \"tests\": \(tests)")
    }

    private static func object(_ members: [(key: String, value: String?)], extra: String) -> String {
        let written = members.compactMap { member in member.value.map { "\"\(member.key)\": \($0)" } }
        return "{\(written.joined(separator: ", "))\(extra)}"
    }

    static let fullTestCase = testCase(
        process: process(ancestors: "[{\"path\": \"/sbin/launchd\", \"teamID\": \"apple\", \"signingID\": \"com.apple.xpc.launchd\"}]"),
        responsible: process(path: "\"/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal\"", signingID: "\"com.apple.Terminal\""),
        expect: "\"REQUIRE_AUTHORIZATION\""
    )

    static let expectedFullTestCase = CELRuleTestCase(
        name: "Finder may write",
        event: CELRuleTestEvent(path: "/etc/pam.d/sudo", access: .write, operation: .open),
        process: CELRuleTestProcess(
            path: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
            teamID: "apple",
            signingID: "com.apple.finder",
            ancestors: [CELRuleTestAncestor(path: "/sbin/launchd", teamID: "apple", signingID: "com.apple.xpc.launchd")]
        ),
        responsible: CELRuleTestProcess(
            path: "/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
            teamID: "apple",
            signingID: "com.apple.Terminal",
            ancestors: []
        ),
        expected: .requireAuthorization
    )

    static let missingFieldInputs: [(text: String, path: String)] = [
        (withTests("[\(testCase(event: nil))]"), "tests[0].event"),
        (withTests("[\(testCase(event: event(path: nil)))]"), "tests[0].event.path"),
        (withTests("[\(testCase(event: event(access: nil)))]"), "tests[0].event.access"),
        (withTests("[\(testCase(event: event(operation: nil)))]"), "tests[0].event.operation"),
        (withTests("[\(testCase(process: nil))]"), "tests[0].process"),
        (withTests("[\(testCase(process: process(path: nil)))]"), "tests[0].process.path"),
        (withTests("[\(testCase(process: process(teamID: nil)))]"), "tests[0].process.teamID"),
        (withTests("[\(testCase(process: process(signingID: nil)))]"), "tests[0].process.signingID"),
        (withTests("[\(testCase(expect: nil))]"), "tests[0].expect")
    ]

    static let unknownKeyInputs: [(text: String, path: String)] = [
        (withTests("[\(testCase(extra: ", \"nme\": \"x\""))]"), "tests[0].nme"),
        (withTests("[\(testCase(event: event(extra: ", \"acess\": \"READ\"")))]"), "tests[0].event.acess"),
        (withTests("[\(testCase(process: process(extra: ", \"team\": \"apple\"")))]"), "tests[0].process.team"),
        (withTests("[\(testCase(process: process(ancestors: "[{\"path\": \"/sbin/launchd\", \"teamID\": \"\", \"signingID\": \"\", \"pid\": 1}]")))]"), "tests[0].process.ancestors[0].pid")
    ]

    static let invalidValueInputs: [(text: String, path: String, reason: String)] = [
        (withTests("[\(testCase(event: event(access: "\"write\"")))]"), "tests[0].event.access", "\"write\" is not one of READ, WRITE"),
        (withTests("[\(testCase(event: event(operation: "\"rename\"")))]"), "tests[0].event.operation", "\"rename\" is not one of open, unlink, create, truncate, readdir"),
        (withTests("[\(testCase(expect: "\"allow\""))]"), "tests[0].expect", "\"allow\" is not one of ALLOW, DENY, REQUIRE_AUTHORIZATION, NOT_APPLICABLE"),
        (withTests("[\(testCase(event: event(path: "\"Documents/a.txt\"")))]"), "tests[0].event.path", "\"Documents/a.txt\" is not an absolute path"),
        (withTests("[\(testCase(event: event(path: "\"~/a.txt\"")))]"), "tests[0].event.path", "\"~/a.txt\" is not an absolute path")
    ]

    static let wrongTypeInputs: [(text: String, path: String, expected: CELRuleJSONType)] = [
        (withTests("{}"), "tests", .array),
        (withTests("[1]"), "tests[0]", .object),
        (withTests("[\(testCase(name: "3"))]"), "tests[0].name", .string),
        (withTests("[\(testCase(event: "[]"))]"), "tests[0].event", .object),
        (withTests("[\(testCase(process: process(ancestors: "{}")))]"), "tests[0].process.ancestors", .array),
        (withTests("[\(testCase(responsible: "\"apple\""))]"), "tests[0].responsible", .object)
    ]

    static var testCaseInputs: [String] {
        [withTests("[\(fullTestCase)]"), withTests("[]"), withTests("[\(testCase(name: nil))]")]
            + missingFieldInputs.map(\.text)
            + unknownKeyInputs.map(\.text)
            + invalidValueInputs.map(\.text)
            + wrongTypeInputs.map(\.text)
    }

    @Test("a full test case decodes to the exact test case")
    func fullTestCaseDecodes() throws {
        let definition = try CELRuleJSONCodec.decode(Self.withTests("[\(Self.fullTestCase)]")).get()
        #expect(definition.tests == [Self.expectedFullTestCase])
    }

    @Test("a test case with no name, no ancestors and no responsible process decodes")
    func shortTestCaseDecodes() throws {
        let definition = try CELRuleJSONCodec.decode(Self.withTests("[\(Self.testCase(name: nil))]")).get()
        let expected = CELRuleTestCase(
            name: nil,
            event: CELRuleTestEvent(path: "/etc/pam.d/sudo", access: .write, operation: .open),
            process: CELRuleTestProcess(path: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder", teamID: "apple", signingID: "com.apple.finder", ancestors: []),
            responsible: nil,
            expected: .allow
        )
        #expect(definition.tests == [expected])
    }

    @Test("an absent tests key and an empty tests array both give no test cases")
    func absentAndEmptyTestsGiveNoTestCases() throws {
        #expect(try CELRuleJSONCodec.decode(Self.document()).get().tests == [])
        #expect(try CELRuleJSONCodec.decode(Self.withTests("[]")).get().tests == [])
    }

    @Test("each missing required test case field is reported with its path")
    func missingTestCaseFields() {
        for (text, path) in Self.missingFieldInputs {
            #expect(Self.failure(text) == .missingField(path: path))
        }
    }

    @Test("an unknown key in each test case object is reported with its path")
    func unknownTestCaseKeys() {
        for (text, path) in Self.unknownKeyInputs {
            #expect(Self.failure(text) == .unknownKey(path: path))
        }
    }

    @Test("an unknown access, operation, expected result or a relative event path is an invalid value")
    func invalidTestCaseValues() {
        for (text, path, reason) in Self.invalidValueInputs {
            #expect(Self.failure(text) == .invalidValue(path: path, reason: reason))
        }
    }

    @Test("a wrong JSON type in a test case is reported with its path")
    func wrongTestCaseTypes() {
        for (text, path, expected) in Self.wrongTypeInputs {
            #expect(Self.failure(text) == .wrongType(path: path, expected: expected))
        }
    }

    @Test("a duplicate key in a test case event is reported with its path")
    func duplicateTestCaseKey() {
        let text = Self.withTests("[\(Self.testCase(event: Self.event(extra: ", \"path\": \"/etc/hosts\"")))]")
        #expect(Self.failure(text) == .duplicateKey(path: "tests[0].event.path"))
    }

    @Test("encode then decode keeps the test cases")
    func testCasesRoundTrip() throws {
        let definition = try CELRuleJSONCodec.decode(Self.withTests("[\(Self.fullTestCase), \(Self.testCase(name: nil))]")).get()
        #expect(definition.tests.count == 2)
        #expect(try CELRuleJSONCodec.decode(CELRuleJSONCodec.encode(definition).get()).get() == definition)
    }

    @Test("encode writes test cases in the user form and leaves out empty ancestors and an absent name")
    func encodeTestCaseUserForm() throws {
        let text = Self.document(extraTopLevel: ", \"tests\": [\(Self.testCase(name: nil))]", mitre: "[\"T1556.003\"]")
        let definition = try CELRuleJSONCodec.decode(text).get()
        let expected = """
        {
          "applies" : {
            "path" : "/etc"
          },
          "authorizationSessionSeconds" : 300,
          "description" : "",
          "evaluate" : "ALLOW",
          "id" : "B0267342-C6B1-4348-8412-C188DF765752",
          "mitre" : [
            "T1556.003"
          ],
          "tests" : [
            {
              "event" : {
                "access" : "WRITE",
                "operation" : "open",
                "path" : "/etc/pam.d/sudo"
              },
              "expect" : "ALLOW",
              "process" : {
                "path" : "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
                "signingID" : "com.apple.finder",
                "teamID" : "apple"
              }
            }
          ],
          "title" : "T"
        }
        """
        #expect(try CELRuleJSONCodec.encode(definition).get() == expected)
    }

    @Test("encode leaves out the tests key when there are no test cases")
    func encodeOmitsEmptyTests() throws {
        let definition = try CELRuleJSONCodec.decode(Self.document()).get()
        #expect(try !CELRuleJSONCodec.encode(definition).get().contains("\"tests\""))
        #expect(try !CELRuleJSONCodec.encodeMetadata(definition).get().contains("\"tests\""))
    }
}
