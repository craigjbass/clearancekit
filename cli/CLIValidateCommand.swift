import Foundation

enum CLIValidateCommand {
    private enum FileOutcome {
        case valid
        case failed
        case unreadable
    }

    static func run(paths: [String], fileSystem: CLIFileSystem) -> CLIResult {
        guard !paths.isEmpty else { return CLIUsage.failure() }
        var standardOutput = ""
        var standardError = ""
        var outcomes: [FileOutcome] = []
        for path in paths {
            let contents: Data
            do {
                contents = try CLIInputOutputFault.attempt(.read, path: path) { try fileSystem.read(path) }
            } catch {
                standardError += error.message
                outcomes.append(.unreadable)
                continue
            }
            let findings = findings(for: CLISourceFileDecoding.decode(contents, path: path))
            guard findings.isEmpty else {
                standardError += findings.map { "\($0.formatted)\n" }.joined()
                outcomes.append(.failed)
                continue
            }
            standardOutput += "\(path): valid.\n"
            outcomes.append(.valid)
        }
        return CLIResult(exitCode: exitCode(for: outcomes), standardOutput: standardOutput, standardError: standardError)
    }

    // An unreadable file is an I/O error, and an I/O error outranks a file that failed its checks.
    private static func exitCode(for outcomes: [FileOutcome]) -> Int32 {
        if outcomes.contains(.unreadable) { return CLIExitCode.usageOrInputOutputError }
        if outcomes.contains(.failed) { return CLIExitCode.fileFailed }
        return CLIExitCode.valid
    }

    private static func findings(for decoding: CLISourceFileDecoding) -> [PresetCatalogFinding] {
        switch decoding {
        case .notUTF8(let finding):
            return [finding]
        case .text(let file):
            return validate(file)
        }
    }

    private static func validate(_ file: PresetSourceFile) -> [PresetCatalogFinding] {
        switch CLIFileKind.of(file.text) {
        case .ruleFile:
            return PresetCatalogValidator.validateRuleFile(file)
        case .presetFile:
            return PresetCatalogValidator.validatePresetFile(file)
        }
    }
}
