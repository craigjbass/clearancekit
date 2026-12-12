import Foundation

enum CLIGeneratePresetsCommand {
    private static let orderFileName = "order.json"
    private static let presetFileExtension = ".json"

    static func run(options arguments: [String], fileSystem: CLIFileSystem) -> CLIResult {
        guard let options = CLIGeneratePresetsOptions.parse(arguments) else { return CLIUsage.failure() }
        do {
            return try generate(options, fileSystem: fileSystem)
        } catch {
            return CLIResult(exitCode: CLIExitCode.usageOrInputOutputError, standardOutput: "", standardError: error.message)
        }
    }

    private static func generate(_ options: CLIGeneratePresetsOptions, fileSystem: CLIFileSystem) throws(CLIInputOutputFault) -> CLIResult {
        let directory = options.presetsDirectory
        let names = try CLIInputOutputFault.attempt(.read, path: directory) { try fileSystem.list(directory) }
        var presets: [PresetSourceFile] = []
        for name in names.filter(isPresetFileName).sorted() {
            presets.append(try source(at: path(of: name, in: directory), fileSystem: fileSystem))
        }
        let order = try source(at: path(of: orderFileName, in: directory), fileSystem: fileSystem)
        let previous = try source(at: options.previousPath, fileSystem: fileSystem)

        let catalog = PresetCatalogValidator.validate(presets: presets, order: order)
        let previousRules = PresetCatalogValidator.validatePrevious(previous)
        guard case .valid(let definitions) = catalog, case .valid(let rules) = previousRules else {
            let findings = findings(of: catalog) + findings(of: previousRules)
            return CLIResult(exitCode: CLIExitCode.fileFailed, standardOutput: "", standardError: findings.map { "\($0.formatted)\n" }.joined())
        }
        let generated = PresetCatalogSwiftWriter.source(catalog: definitions, previous: rules)
        try CLIInputOutputFault.attempt(.write, path: options.outputPath) { try fileSystem.writeIfChanged(generated, to: options.outputPath) }
        return CLIResult(exitCode: CLIExitCode.valid, standardOutput: "", standardError: "")
    }

    private static func isPresetFileName(_ name: String) -> Bool {
        name.hasSuffix(presetFileExtension) && name != orderFileName
    }

    private static func findings(of validation: PresetCatalogValidation) -> [PresetCatalogFinding] {
        guard case .invalid(let findings) = validation else { return [] }
        return findings
    }

    private static func findings(of validation: PresetPreviousValidation) -> [PresetCatalogFinding] {
        guard case .invalid(let findings) = validation else { return [] }
        return findings
    }

    private static func source(at path: String, fileSystem: CLIFileSystem) throws(CLIInputOutputFault) -> PresetSourceFile {
        let text = try CLIInputOutputFault.attempt(.read, path: path) { try fileSystem.read(path) }
        return PresetSourceFile(path: path, text: text)
    }

    private static func path(of name: String, in directory: String) -> String {
        (directory as NSString).appendingPathComponent(name)
    }
}
