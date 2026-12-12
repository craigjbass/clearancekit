import Foundation

enum CLIFileKind: Equatable {
    case ruleFile
    case presetFile

    private struct TopLevelKeys: Decodable {
        let hasSchemaVersion: Bool

        private enum CodingKeys: String, CodingKey {
            case schemaVersion
        }

        init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            hasSchemaVersion = container.contains(.schemaVersion)
        }
    }

    // Text that is not a JSON object goes to the rule check, which reports the fault with its line.
    static func of(_ text: String) -> CLIFileKind {
        do {
            let keys = try JSONDecoder().decode(TopLevelKeys.self, from: Data(text.utf8))
            return keys.hasSchemaVersion ? .presetFile : .ruleFile
        } catch is DecodingError {
            return .ruleFile
        } catch {
            preconditionFailure("JSONDecoder throws only DecodingError, got \(error)")
        }
    }
}
