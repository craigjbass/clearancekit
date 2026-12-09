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
        static let document = "$"
    }

    private enum Key {
        static let path = "path"
        static let when = "when"
    }

    private static let topLevelKeys: Set<String> = [
        Field.id, Field.title, Field.description, Field.mitre, Field.applies, Field.evaluate, Field.authorizationSessionSeconds
    ]
    private static let appliesKeys: Set<String> = [Key.path, Key.when]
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

        let id: String
        let title: String
        let description: String
        let mitre: [String]
        let applies: Applies
        let evaluate: String
        let authorizationSessionSeconds: Double

        init(_ definition: CELRuleDefinition) {
            id = definition.id.uuidString
            title = definition.title
            description = definition.ruleDescription
            mitre = definition.mitreTechniqueIDs.map(\.identifier)
            applies = Applies(path: definition.appliesPath, when: definition.appliesCondition)
            evaluate = definition.evaluation
            authorizationSessionSeconds = definition.authorizationSessionDuration
        }
    }

    private struct MetadataDocument: Encodable {
        struct Applies: Encodable {
            let path: String
        }

        let id: String
        let title: String
        let description: String
        let mitre: [String]
        let applies: Applies
        let authorizationSessionSeconds: Double

        init(_ definition: CELRuleDefinition) {
            id = definition.id.uuidString
            title = definition.title
            description = definition.ruleDescription
            mitre = definition.mitreTechniqueIDs.map(\.identifier)
            applies = Applies(path: definition.appliesPath)
            authorizationSessionSeconds = definition.authorizationSessionDuration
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
            let position = lineAndColumn(of: offset, in: data)
            return .failure(.syntax(line: position.line, column: position.column, message: "The JSON nests deeper than \(maximumNestingDepth) levels."))
        }
        do {
            return .success(try JSONSerialization.jsonObject(with: data))
        } catch let error as NSError {
            let offset = (error.userInfo[syntaxErrorIndexKey] as? Int) ?? data.count
            let position = lineAndColumn(of: offset, in: data)
            return .failure(.syntax(line: position.line, column: position.column, message: error.localizedDescription))
        }
    }

    private static func lineAndColumn(of offset: Int, in data: Data) -> (line: Int, column: Int) {
        let clampedOffset = min(max(offset, 0), data.count)
        let prefix = String(decoding: data.prefix(clampedOffset), as: UTF8.self)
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
            guard !title.isEmpty else { throw CELRuleJSONError.invalidValue(path: Field.title, reason: "the title is empty") }
            let description = try optionalString(object[Field.description], at: Field.description) ?? defaultDescription
            let mitre = try techniqueIDs(object[Field.mitre])
            let applies = try requireObject(at: Field.applies)(try required(object[Field.applies], at: Field.applies)).get()
            let appliesPath = try requiredString(applies[Key.path], at: Field.appliesPath)
            let appliesWhen = try optionalString(applies[Key.when], at: Field.appliesWhen)
            let evaluate = try requiredString(object[Field.evaluate], at: Field.evaluate)
            let seconds = try sessionSeconds(object[Field.authorizationSessionSeconds])
            return .success(CELRuleDefinition(
                id: id,
                title: title,
                ruleDescription: description,
                mitreTechniqueIDs: mitre,
                appliesPath: appliesPath,
                appliesCondition: appliesWhen,
                evaluation: evaluate,
                authorizationSessionDuration: seconds,
                tests: []
            ))
        } catch {
            return .failure(error)
        }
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
