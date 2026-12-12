struct CLIGeneratePresetsOptions: Equatable {
    let presetsDirectory: String
    let previousPaths: [String]
    let outputPath: String

    private static let presetsFlag = "--presets"
    private static let previousFlag = "--previous"
    private static let outputFlag = "--output"
    private static let singleValueFlags: Set<String> = [presetsFlag, outputFlag]

    static func parse(_ arguments: [String]) -> CLIGeneratePresetsOptions? {
        guard arguments.count.isMultiple(of: 2) else { return nil }
        var valuesByFlag: [String: String] = [:]
        var previousPaths: [String] = []
        for index in stride(from: 0, to: arguments.count, by: 2) {
            let flag = arguments[index]
            let flagValue = arguments[index + 1]
            if flag == previousFlag {
                previousPaths.append(flagValue)
                continue
            }
            guard singleValueFlags.contains(flag), valuesByFlag[flag] == nil else { return nil }
            valuesByFlag[flag] = flagValue
        }
        guard let presetsDirectory = valuesByFlag[presetsFlag],
              let outputPath = valuesByFlag[outputFlag],
              !previousPaths.isEmpty else { return nil }
        return CLIGeneratePresetsOptions(presetsDirectory: presetsDirectory, previousPaths: previousPaths, outputPath: outputPath)
    }
}
