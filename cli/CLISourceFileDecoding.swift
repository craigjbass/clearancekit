import Foundation

enum CLISourceFileDecoding: Equatable {
    case text(PresetSourceFile)
    case notUTF8(PresetCatalogFinding)

    private static let notUTF8Text = "the file is not UTF-8 text."

    static func decode(_ contents: Data, path: String) -> CLISourceFileDecoding {
        guard let text = String(data: contents, encoding: .utf8) else {
            return .notUTF8(PresetCatalogFinding(path: path, line: PresetJSONText.firstLine, ruleID: nil, text: notUTF8Text))
        }
        return .text(PresetSourceFile(path: path, text: text))
    }
}
