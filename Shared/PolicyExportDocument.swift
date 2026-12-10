//
//  PolicyExportDocument.swift
//  clearancekit
//

import Foundation

enum PolicyExportDecodeError: Error, Equatable, LocalizedError {
    case unsupportedSchemaVersion(Int)

    var errorDescription: String? {
        switch self {
        case .unsupportedSchemaVersion(let version):
            return "The file uses schema version \(version). This app reads versions 1 and 2."
        }
    }
}

/// Container written to / read from a `.json` policy export file.
/// Version 1 held `FAARule` values. Version 2 holds `CELRuleDefinition` values.
struct PolicyExportDocument: Codable {
    static let currentSchemaVersion = 2

    let schemaVersion: Int
    let exportedAt: Date
    let rules: [CELRuleDefinition]

    init(rules: [CELRuleDefinition], exportedAt: Date) {
        self.schemaVersion = Self.currentSchemaVersion
        self.exportedAt = exportedAt
        self.rules = rules
    }

    private enum CodingKeys: String, CodingKey {
        case schemaVersion
        case exportedAt
        case rules
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let version = try container.decode(Int.self, forKey: .schemaVersion)
        exportedAt = try container.decode(Date.self, forKey: .exportedAt)
        switch version {
        case 1:
            let legacyRules = try container.decode([FAARule].self, forKey: .rules)
            rules = legacyRules.map(FAARuleTranslator.definition(for:))
        case Self.currentSchemaVersion:
            rules = try container.decode([CELRuleDefinition].self, forKey: .rules)
        default:
            throw PolicyExportDecodeError.unsupportedSchemaVersion(version)
        }
        schemaVersion = version
    }

    // MARK: - Serialisation helpers

    static func encode(_ document: PolicyExportDocument) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        return try encoder.encode(document)
    }

    static func decode(from data: Data) throws -> PolicyExportDocument {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try decoder.decode(PolicyExportDocument.self, from: data)
    }
}
