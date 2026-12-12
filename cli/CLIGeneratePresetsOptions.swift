struct CLIGeneratePresetsOptions: Equatable {
    let presetsDirectory: String
    let previousPath: String
    let outputPath: String

    private static let presetsFlag = "--presets"
    private static let previousFlag = "--previous"
    private static let outputFlag = "--output"
    private static let knownFlags: Set<String> = [presetsFlag, previousFlag, outputFlag]

    static func parse(_ arguments: [String]) -> CLIGeneratePresetsOptions? {
        guard arguments.count == knownFlags.count * 2 else { return nil }
        var valuesByFlag: [String: String] = [:]
        for index in stride(from: 0, to: arguments.count, by: 2) {
            let flag = arguments[index]
            guard knownFlags.contains(flag), valuesByFlag[flag] == nil else { return nil }
            valuesByFlag[flag] = arguments[index + 1]
        }
        guard let presetsDirectory = valuesByFlag[presetsFlag],
              let previousPath = valuesByFlag[previousFlag],
              let outputPath = valuesByFlag[outputFlag] else { return nil }
        return CLIGeneratePresetsOptions(presetsDirectory: presetsDirectory, previousPath: previousPath, outputPath: outputPath)
    }
}
