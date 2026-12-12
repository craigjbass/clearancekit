enum CLIValidateCommand {
    private static let presetFileKey = "schemaVersion"

    static func run(paths: [String], fileSystem: CLIFileSystem) -> CLIResult {
        guard !paths.isEmpty else { return CLIUsage.failure() }
        var standardOutput = ""
        var standardError = ""
        var exitCode = CLIExitCode.valid
        for path in paths {
            let text: String
            do {
                text = try CLIInputOutputFault.attempt(.read, path: path) { try fileSystem.read(path) }
            } catch {
                standardError += error.message
                exitCode = CLIExitCode.usageOrInputOutputError
                continue
            }
            let findings = validate(PresetSourceFile(path: path, text: text))
            guard findings.isEmpty else {
                standardError += findings.map { "\($0.formatted)\n" }.joined()
                exitCode = max(exitCode, CLIExitCode.fileFailed)
                continue
            }
            standardOutput += "\(path): valid.\n"
        }
        return CLIResult(exitCode: exitCode, standardOutput: standardOutput, standardError: standardError)
    }

    private static func validate(_ file: PresetSourceFile) -> [PresetCatalogFinding] {
        guard isPresetFile(file.text) else { return PresetCatalogValidator.validateRuleFile(file) }
        return PresetCatalogValidator.validatePresetFile(file)
    }

    // Text that is not valid JSON goes to the rule check, which reports the syntax fault with its line.
    private static func isPresetFile(_ text: String) -> Bool {
        guard case .success(let parsed) = PresetJSONText.parse(text),
              let object = parsed as? [String: Any] else { return false }
        return object.keys.contains(presetFileKey)
    }
}
