import Foundation

struct CompiledCELRuleDocument {
    let definition: CELRuleDefinition
    let rule: CELRule
}

enum CELRuleJSONCodec {
    private enum Field {
        static let id = "id"
        static let title = "title"
        static let description = "description"
        static let mitre = "mitre"
        static let applies = "applies"
        static let appliesPath = "applies.path"
        static let appliesWhen = "applies.when"
        static let evaluate = "evaluate"
        static let authorizationSessionSeconds = "authorizationSessionSeconds"
        static let doubleStarParentMatching = "doubleStarParentMatching"
        static let tests = "tests"
        static let document = "$"
    }

    private enum Key {
        static let path = "path"
        static let when = "when"
        static let name = "name"
        static let event = "event"
        static let process = "process"
        static let responsible = "responsible"
        static let expect = "expect"
        static let access = "access"
        static let operation = "operation"
        static let teamID = "teamID"
        static let signingID = "signingID"
        static let ancestors = "ancestors"
    }

    private static let topLevelKeys: Set<String> = [
        Field.id, Field.title, Field.description, Field.mitre, Field.applies, Field.evaluate, Field.authorizationSessionSeconds,
        Field.doubleStarParentMatching, Field.tests
    ]
    private static let doubleStarParentMatchingValues: [DoubleStarParentMatching] = [.allNestedDirectories, .stopAtDoubleStar]
    private static let appliesKeys: Set<String> = [Key.path, Key.when]
    private static let testCaseKeys: Set<String> = [Key.name, Key.event, Key.process, Key.responsible, Key.expect]
    private static let testEventKeys: Set<String> = [Key.path, Key.access, Key.operation]
    private static let testProcessKeys: Set<String> = [Key.path, Key.teamID, Key.signingID, Key.ancestors]
    private static let testAncestorKeys: Set<String> = [Key.path, Key.teamID, Key.signingID]
    private static let testOperations = FileOperation.allCases.filter { $0.pathCount == .onePath }
    private static let absolutePathPrefix = "/"
    private static let maximumDocumentBytes = 65_536
    private static let maximumNestingDepth = 32
    private static let defaultDescription = ""
    private static let syntaxErrorIndexKey = "NSJSONSerializationErrorIndex"

    static func decode(_ text: String) -> Result<CELRuleDefinition, CELRuleJSONError> {
        decodeCompiled(text).map(\.definition)
    }

    static func decodeCompiled(_ text: String) -> Result<CompiledCELRuleDocument, CELRuleJSONError> {
        checkSize(text.utf8.count)
            .flatMap { parse(text) }
            .flatMap(checkDuplicates(in: text))
            .flatMap(requireObject(at: Field.document))
            .flatMap(checkUnknownKeys)
            .flatMap(buildDefinition)
            .flatMap(compileChecked)
    }

    static func decodeCompiled(metadata: String, appliesWhen: String, evaluate: String) -> Result<CompiledCELRuleDocument, CELRuleJSONError> {
        checkSize(metadata.utf8.count)
            .flatMap { parse(metadata) }
            .flatMap(checkDuplicates(in: metadata))
            .flatMap(requireObject(at: Field.document))
            .flatMap(rejectCELFields)
            .flatMap(checkUnknownKeys)
            .map { insertCEL(into: $0, appliesWhen: appliesWhen, evaluate: evaluate) }
            .flatMap(buildDefinition)
            .flatMap(checkJoinedSize)
            .flatMap(compileChecked)
    }

    static func encode(_ definition: CELRuleDefinition) -> Result<String, CELRuleJSONError> {
        sessionSeconds(definition.authorizationSessionDuration)
            .flatMap { _ in encodeDocument(UserDocument(definition)) }
    }

    static func encodeMetadata(_ definition: CELRuleDefinition) -> Result<String, CELRuleJSONError> {
        sessionSeconds(definition.authorizationSessionDuration)
            .flatMap { _ in encodeDocument(MetadataDocument(definition)) }
    }

    private static func encodeDocument(_ document: some Encodable) -> Result<String, CELRuleJSONError> {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        do {
            return .success(String(decoding: try encoder.encode(document), as: UTF8.self))
        } catch {
            return .failure(.invalidValue(path: Field.document, reason: error.localizedDescription))
        }
    }

    private struct UserDocument: Encodable {
        struct Applies: Encodable {
            let path: String
            let when: String?
        }

        private enum CodingKeys: String, CodingKey {
            case id, title, description, mitre, applies, evaluate, authorizationSessionSeconds, doubleStarParentMatching, tests
        }

        let id: String
        let title: String
        let description: String
        let mitre: [String]
        let applies: Applies
        let evaluate: String
        let authorizationSessionSeconds: Double
        let doubleStarParentMatching: DoubleStarParentMatching
        let tests: [UserTestCase]

        init(_ definition: CELRuleDefinition) {
            id = definition.id.uuidString
            title = definition.title
            description = definition.ruleDescription
            mitre = definition.mitreTechniqueIDs.map(\.identifier)
            applies = Applies(path: definition.appliesPath, when: definition.appliesCondition)
            evaluate = definition.evaluation
            authorizationSessionSeconds = definition.authorizationSessionDuration
            doubleStarParentMatching = definition.doubleStarParentMatching
            tests = definition.tests.map(UserTestCase.init)
        }

        func encode(to encoder: Encoder) throws {
            var container = encoder.container(keyedBy: CodingKeys.self)
            try container.encode(id, forKey: .id)
            try container.encode(title, forKey: .title)
            try container.encode(description, forKey: .description)
            try container.encode(mitre, forKey: .mitre)
            try container.encode(applies, forKey: .applies)
            try container.encode(evaluate, forKey: .evaluate)
            try container.encode(authorizationSessionSeconds, forKey: .authorizationSessionSeconds)
            try encodeUnlessDefault(doubleStarParentMatching, forKey: .doubleStarParentMatching, in: &container)
            try encodeUnlessEmpty(tests, forKey: .tests, in: &container)
        }
    }

    private struct MetadataDocument: Encodable {
        struct Applies: Encodable {
            let path: String
        }

        private enum CodingKeys: String, CodingKey {
            case id, title, description, mitre, applies, authorizationSessionSeconds, doubleStarParentMatching, tests
        }

        let id: String
        let title: String
        let description: String
        let mitre: [String]
        let applies: Applies
        let authorizationSessionSeconds: Double
        let doubleStarParentMatching: DoubleStarParentMatching
        let tests: [UserTestCase]

        init(_ definition: CELRuleDefinition) {
            id = definition.id.uuidString
            title = definition.title
            description = definition.ruleDescription
            mitre = definition.mitreTechniqueIDs.map(\.identifier)
            applies = Applies(path: definition.appliesPath)
            authorizationSessionSeconds = definition.authorizationSessionDuration
            doubleStarParentMatching = definition.doubleStarParentMatching
            tests = definition.tests.map(UserTestCase.init)
        }

        func encode(to encoder: Encoder) throws {
            var container = encoder.container(keyedBy: CodingKeys.self)
            try container.encode(id, forKey: .id)
            try container.encode(title, forKey: .title)
            try container.encode(description, forKey: .description)
            try container.encode(mitre, forKey: .mitre)
            try container.encode(applies, forKey: .applies)
            try container.encode(authorizationSessionSeconds, forKey: .authorizationSessionSeconds)
            try encodeUnlessDefault(doubleStarParentMatching, forKey: .doubleStarParentMatching, in: &container)
            try encodeUnlessEmpty(tests, forKey: .tests, in: &container)
        }
    }

    // A rule that protects all nested directories writes the same JSON as
    // before the key existed. Only the compatibility mode writes the key.
    private static func encodeUnlessDefault<Keys: CodingKey>(
        _ matching: DoubleStarParentMatching,
        forKey key: Keys,
        in container: inout KeyedEncodingContainer<Keys>
    ) throws {
        switch matching {
        case .allNestedDirectories: return
        case .stopAtDoubleStar: try container.encode(matching, forKey: key)
        }
    }

    // A rule with no test cases writes the same JSON as before test cases existed,
    // and a short test case stays short, so an empty array writes no key.
    private static func encodeUnlessEmpty<Element: Encodable, Keys: CodingKey>(
        _ elements: [Element],
        forKey key: Keys,
        in container: inout KeyedEncodingContainer<Keys>
    ) throws {
        guard !elements.isEmpty else { return }
        try container.encode(elements, forKey: key)
    }

    // The user JSON names access and expected results with the CEL constant names,
    // so these names differ from the stored Codable form of the Shared types.
    private enum UserTestAccess: String, CaseIterable {
        case read = "READ"
        case write = "WRITE"

        init(_ access: CELRuleTestAccess) {
            switch access {
            case .read: self = .read
            case .write: self = .write
            }
        }

        var access: CELRuleTestAccess {
            switch self {
            case .read: return .read
            case .write: return .write
            }
        }
    }

    static func outcomeName(_ outcome: CELRuleTestOutcome) -> String {
        UserTestOutcome(outcome).rawValue
    }

    private enum UserTestOutcome: String, CaseIterable {
        case allow = "ALLOW"
        case deny = "DENY"
        case requireAuthorization = "REQUIRE_AUTHORIZATION"
        case notApplicable = "NOT_APPLICABLE"

        init(_ outcome: CELRuleTestOutcome) {
            switch outcome {
            case .allow: self = .allow
            case .deny: self = .deny
            case .requireAuthorization: self = .requireAuthorization
            case .notApplicable: self = .notApplicable
            }
        }

        var outcome: CELRuleTestOutcome {
            switch self {
            case .allow: return .allow
            case .deny: return .deny
            case .requireAuthorization: return .requireAuthorization
            case .notApplicable: return .notApplicable
            }
        }
    }

    private struct UserTestCase: Encodable {
        struct Event: Encodable {
            let path: String
            let access: String
            let operation: String
        }

        struct Ancestor: Encodable {
            let path: String
            let teamID: String
            let signingID: String
        }

        struct Process: Encodable {
            private enum CodingKeys: String, CodingKey {
                case path, teamID, signingID, ancestors
            }

            let path: String
            let teamID: String
            let signingID: String
            let ancestors: [Ancestor]

            init(_ process: CELRuleTestProcess) {
                path = process.path
                teamID = process.teamID
                signingID = process.signingID
                ancestors = process.ancestors.map { Ancestor(path: $0.path, teamID: $0.teamID, signingID: $0.signingID) }
            }

            func encode(to encoder: Encoder) throws {
                var container = encoder.container(keyedBy: CodingKeys.self)
                try container.encode(path, forKey: .path)
                try container.encode(teamID, forKey: .teamID)
                try container.encode(signingID, forKey: .signingID)
                try encodeUnlessEmpty(ancestors, forKey: .ancestors, in: &container)
            }
        }

        let name: String?
        let event: Event
        let process: Process
        let responsible: Process?
        let expect: String

        init(_ testCase: CELRuleTestCase) {
            name = testCase.name
            event = Event(
                path: testCase.event.path,
                access: UserTestAccess(testCase.event.access).rawValue,
                operation: testCase.event.operation.rawValue
            )
            process = Process(testCase.process)
            responsible = testCase.responsible.map(Process.init)
            expect = UserTestOutcome(testCase.expected).rawValue
        }
    }

    // MARK: Syntax

    private static func checkSize(_ byteCount: Int) -> Result<Void, CELRuleJSONError> {
        guard byteCount <= maximumDocumentBytes else {
            return .failure(.invalidValue(path: Field.document, reason: "the document is larger than \(maximumDocumentBytes) bytes"))
        }
        return .success(())
    }

    private static func checkJoinedSize(_ definition: CELRuleDefinition) -> Result<CELRuleDefinition, CELRuleJSONError> {
        encode(definition)
            .flatMap { checkSize($0.utf8.count) }
            .map { definition }
    }

    private static func parse(_ text: String) -> Result<Any, CELRuleJSONError> {
        let data = Data(text.utf8)
        if let offset = CELRuleJSONKeyScanner.offsetExceedingNestingLimit(maximumNestingDepth, in: text) {
            let position = lineAndColumn(ofUTF8Offset: offset, in: text)
            return .failure(.syntax(line: position.line, column: position.column, message: "The JSON nests deeper than \(maximumNestingDepth) levels."))
        }
        do {
            return .success(try JSONSerialization.jsonObject(with: data))
        } catch let error as NSError {
            let offset = (error.userInfo[syntaxErrorIndexKey] as? Int) ?? data.count
            let position = lineAndColumn(ofUTF8Offset: offset, in: text)
            return .failure(.syntax(line: position.line, column: position.column, message: error.localizedDescription))
        }
    }

    static func lineAndColumn(ofUTF8Offset offset: Int, in text: String) -> (line: Int, column: Int) {
        let bytes = text.utf8
        let clampedOffset = min(max(offset, 0), bytes.count)
        let prefix = String(decoding: bytes.prefix(clampedOffset), as: UTF8.self)
        var line = 1
        var column = 1
        for character in prefix {
            if character.isNewline {
                line += 1
                column = 1
            } else {
                column += 1
            }
        }
        return (line, column)
    }

    private static func checkDuplicates(in text: String) -> (Any) -> Result<Any, CELRuleJSONError> {
        { parsed in
            guard let path = CELRuleJSONKeyScanner.firstDuplicateKeyPath(in: text) else { return .success(parsed) }
            return .failure(.duplicateKey(path: path))
        }
    }

    // MARK: Structure

    private static func requireObject(at path: String) -> (Any) -> Result<[String: Any], CELRuleJSONError> {
        { value in
            guard let object = value as? [String: Any] else { return .failure(.wrongType(path: path, expected: .object)) }
            return .success(object)
        }
    }

    private static func rejectCELFields(_ object: [String: Any]) -> Result<[String: Any], CELRuleJSONError> {
        if let value = object[Field.evaluate] {
            return .failure(celFieldInMetadata(value, at: Field.evaluate))
        }
        if let applies = object[Field.applies] as? [String: Any], let value = applies[Key.when] {
            return .failure(celFieldInMetadata(value, at: Field.appliesWhen))
        }
        return .success(object)
    }

    private static func celFieldInMetadata(_ value: Any, at path: String) -> CELRuleJSONError {
        guard value is String else { return .wrongType(path: path, expected: .string) }
        return .celFieldInMetadata(path: path)
    }

    private static func insertCEL(into object: [String: Any], appliesWhen: String, evaluate: String) -> [String: Any] {
        var joined = object
        joined[Field.evaluate] = evaluate
        guard !appliesWhen.allSatisfy(\.isWhitespace), var applies = object[Field.applies] as? [String: Any] else { return joined }
        applies[Key.when] = appliesWhen
        joined[Field.applies] = applies
        return joined
    }

    private static func checkUnknownKeys(_ object: [String: Any]) -> Result<[String: Any], CELRuleJSONError> {
        if let unknown = object.keys.sorted().first(where: { !topLevelKeys.contains($0) }) {
            return .failure(.unknownKey(path: unknown))
        }
        if let applies = object[Field.applies] as? [String: Any],
           let unknown = applies.keys.sorted().first(where: { !appliesKeys.contains($0) }) {
            return .failure(.unknownKey(path: "\(Field.applies).\(unknown)"))
        }
        return .success(object)
    }

    // MARK: Values

    private static func buildDefinition(_ object: [String: Any]) -> Result<CELRuleDefinition, CELRuleJSONError> {
        do throws(CELRuleJSONError) {
            let identifier = try requiredString(object[Field.id], at: Field.id)
            guard let id = UUID(uuidString: identifier) else {
                throw CELRuleJSONError.invalidValue(path: Field.id, reason: "\"\(identifier)\" is not a UUID")
            }
            let title = try requiredString(object[Field.title], at: Field.title)
            guard !CELRuleDefinition.isBlankTitle(title) else { throw CELRuleJSONError.invalidValue(path: Field.title, reason: "the title is empty") }
            let description = try optionalString(object[Field.description], at: Field.description) ?? defaultDescription
            let mitre = try techniqueIDs(object[Field.mitre])
            let applies = try requireObject(at: Field.applies)(try required(object[Field.applies], at: Field.applies)).get()
            let appliesPath = try requiredString(applies[Key.path], at: Field.appliesPath)
            let appliesWhen = try optionalString(applies[Key.when], at: Field.appliesWhen)
            let evaluate = try requiredString(object[Field.evaluate], at: Field.evaluate)
            let seconds = try sessionSeconds(object[Field.authorizationSessionSeconds])
            let doubleStarParentMatching = try optionalDoubleStarParentMatching(object[Field.doubleStarParentMatching])
            let tests = try testCases(object[Field.tests])
            return .success(CELRuleDefinition(
                id: id,
                title: title,
                ruleDescription: description,
                mitreTechniqueIDs: mitre,
                appliesPath: appliesPath,
                appliesCondition: appliesWhen,
                evaluation: evaluate,
                authorizationSessionDuration: seconds,
                doubleStarParentMatching: doubleStarParentMatching,
                tests: tests
            ))
        } catch {
            return .failure(error)
        }
    }

    // An absent key means all nested directories: the editor writes the key only for the compatibility mode.
    private static func optionalDoubleStarParentMatching(_ value: Any?) throws(CELRuleJSONError) -> DoubleStarParentMatching {
        guard value != nil else { return .allNestedDirectories }
        return try enumeratedString(value, at: Field.doubleStarParentMatching, accepted: doubleStarParentMatchingValues, name: \.rawValue)
    }

    private static func required(_ value: Any?, at path: String) throws(CELRuleJSONError) -> Any {
        guard let value else { throw CELRuleJSONError.missingField(path: path) }
        return value
    }

    private static func requiredString(_ value: Any?, at path: String) throws(CELRuleJSONError) -> String {
        guard let string = try required(value, at: path) as? String else {
            throw CELRuleJSONError.wrongType(path: path, expected: .string)
        }
        return string
    }

    private static func optionalString(_ value: Any?, at path: String) throws(CELRuleJSONError) -> String? {
        guard value != nil else { return nil }
        return try requiredString(value, at: path)
    }

    private static func object(_ value: Any?, at path: String, keys: Set<String>) throws(CELRuleJSONError) -> [String: Any] {
        let object = try requireObject(at: path)(try required(value, at: path)).get()
        if let unknown = object.keys.sorted().first(where: { !keys.contains($0) }) {
            throw .unknownKey(path: "\(path).\(unknown)")
        }
        return object
    }

    private static func optionalObject(_ value: Any?, at path: String, keys: Set<String>) throws(CELRuleJSONError) -> [String: Any]? {
        guard value != nil else { return nil }
        return try object(value, at: path, keys: keys)
    }

    // An absent array means no entries: the tests key and the ancestors key are optional in the user JSON.
    private static func optionalArray(_ value: Any?, at path: String) throws(CELRuleJSONError) -> [(path: String, element: Any)] {
        guard let value else { return [] }
        guard let entries = value as? [Any] else { throw .wrongType(path: path, expected: .array) }
        return entries.enumerated().map { index, entry in ("\(path)[\(index)]", entry) }
    }

    private static func enumeratedString<Accepted>(
        _ value: Any?,
        at path: String,
        accepted: [Accepted],
        name: (Accepted) -> String
    ) throws(CELRuleJSONError) -> Accepted {
        let string = try requiredString(value, at: path)
        guard let match = accepted.first(where: { name($0) == string }) else {
            let names = accepted.map(name).joined(separator: ", ")
            throw .invalidValue(path: path, reason: "\"\(string)\" is not one of \(names)")
        }
        return match
    }

    private static func testCases(_ value: Any?) throws(CELRuleJSONError) -> [CELRuleTestCase] {
        var testCases: [CELRuleTestCase] = []
        for (path, entry) in try optionalArray(value, at: Field.tests) {
            testCases.append(try testCase(entry, at: path))
        }
        return testCases
    }

    private static func testCase(_ value: Any, at path: String) throws(CELRuleJSONError) -> CELRuleTestCase {
        let testCase = try object(value, at: path, keys: testCaseKeys)
        let name = try optionalString(testCase[Key.name], at: "\(path).\(Key.name)")
        let event = try testEvent(testCase[Key.event], at: "\(path).\(Key.event)")
        let process = try testProcess(testCase[Key.process], at: "\(path).\(Key.process)")
        let responsiblePath = "\(path).\(Key.responsible)"
        let responsible = try optionalObject(testCase[Key.responsible], at: responsiblePath, keys: testProcessKeys)
            .map { object throws(CELRuleJSONError) in try testProcessFields(object, at: responsiblePath) }
        let expected = try enumeratedString(testCase[Key.expect], at: "\(path).\(Key.expect)", accepted: UserTestOutcome.allCases, name: \.rawValue)
        return CELRuleTestCase(name: name, event: event, process: process, responsible: responsible, expected: expected.outcome)
    }

    private static func testEvent(_ value: Any?, at path: String) throws(CELRuleJSONError) -> CELRuleTestEvent {
        let event = try object(value, at: path, keys: testEventKeys)
        let eventPath = try absolutePath(event[Key.path], at: "\(path).\(Key.path)")
        let access = try enumeratedString(event[Key.access], at: "\(path).\(Key.access)", accepted: UserTestAccess.allCases, name: \.rawValue)
        let operation = try enumeratedString(event[Key.operation], at: "\(path).\(Key.operation)", accepted: testOperations, name: \.rawValue)
        return CELRuleTestEvent(path: eventPath, access: access.access, operation: operation)
    }

    private static func absolutePath(_ value: Any?, at path: String) throws(CELRuleJSONError) -> String {
        let string = try requiredString(value, at: path)
        guard string.hasPrefix(absolutePathPrefix) else {
            throw .invalidValue(path: path, reason: "\"\(string)\" is not an absolute path")
        }
        return string
    }

    private static func testProcess(_ value: Any?, at path: String) throws(CELRuleJSONError) -> CELRuleTestProcess {
        try testProcessFields(try object(value, at: path, keys: testProcessKeys), at: path)
    }

    private static func testProcessFields(_ process: [String: Any], at path: String) throws(CELRuleJSONError) -> CELRuleTestProcess {
        let processPath = try requiredString(process[Key.path], at: "\(path).\(Key.path)")
        let teamID = try requiredString(process[Key.teamID], at: "\(path).\(Key.teamID)")
        let signingID = try requiredString(process[Key.signingID], at: "\(path).\(Key.signingID)")
        var ancestors: [CELRuleTestAncestor] = []
        for (ancestorPath, entry) in try optionalArray(process[Key.ancestors], at: "\(path).\(Key.ancestors)") {
            ancestors.append(try testAncestor(entry, at: ancestorPath))
        }
        return CELRuleTestProcess(path: processPath, teamID: teamID, signingID: signingID, ancestors: ancestors)
    }

    private static func testAncestor(_ value: Any, at path: String) throws(CELRuleJSONError) -> CELRuleTestAncestor {
        let ancestor = try object(value, at: path, keys: testAncestorKeys)
        return CELRuleTestAncestor(
            path: try requiredString(ancestor[Key.path], at: "\(path).\(Key.path)"),
            teamID: try requiredString(ancestor[Key.teamID], at: "\(path).\(Key.teamID)"),
            signingID: try requiredString(ancestor[Key.signingID], at: "\(path).\(Key.signingID)")
        )
    }

    private static func techniqueIDs(_ value: Any?) throws(CELRuleJSONError) -> [MITRETechniqueID] {
        guard let value else { return [] }
        guard let entries = value as? [Any] else { throw CELRuleJSONError.wrongType(path: Field.mitre, expected: .array) }
        var techniqueIDs: [MITRETechniqueID] = []
        for (index, entry) in entries.enumerated() {
            let path = "\(Field.mitre)[\(index)]"
            let identifier = try requiredString(entry, at: path)
            guard let techniqueID = MITRETechniqueID(identifier) else {
                throw .invalidValue(path: path, reason: "\"\(identifier)\" is not a MITRE ATT&CK technique ID")
            }
            techniqueIDs.append(techniqueID)
        }
        return techniqueIDs
    }

    private static func sessionSeconds(_ value: Any?) throws(CELRuleJSONError) -> TimeInterval {
        guard let value else { return CELRuleDefinition.defaultAuthorizationSessionDuration }
        guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID() else {
            throw .wrongType(path: Field.authorizationSessionSeconds, expected: .number)
        }
        return try sessionSeconds(number.doubleValue).get()
    }

    private static func sessionSeconds(_ seconds: TimeInterval) -> Result<TimeInterval, CELRuleJSONError> {
        guard seconds.isFinite, seconds > 0 else {
            return .failure(.invalidValue(path: Field.authorizationSessionSeconds, reason: "the session length must be a finite number greater than zero"))
        }
        return .success(seconds)
    }

    // MARK: Compile

    private static func compileChecked(_ definition: CELRuleDefinition) -> Result<CompiledCELRuleDocument, CELRuleJSONError> {
        switch CELRuleDefinitionCompiler.compile(definition, source: .user) {
        case .success(let rule):
            return .success(CompiledCELRuleDocument(definition: definition, rule: rule))
        case .failure(.invalidPath(let error)):
            return .failure(.invalidValue(path: Field.appliesPath, reason: "\(error)"))
        case .failure(.appliesCondition(let error)):
            return .failure(.celError(field: Field.appliesWhen, error))
        case .failure(.appliesConditionIssue(let issue)):
            return .failure(.invalidValue(path: Field.appliesWhen, reason: "\(issue)"))
        case .failure(.evaluation(let error)):
            return .failure(.celError(field: Field.evaluate, error))
        }
    }
}
