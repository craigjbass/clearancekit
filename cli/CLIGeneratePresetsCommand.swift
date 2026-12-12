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
        var presetDecodings: [CLISourceFileDecoding] = []
        for name in names.filter(isPresetFileName).sorted() {
            presetDecodings.append(try decoding(at: path(of: name, in: directory), fileSystem: fileSystem))
        }
        let orderDecoding = try decoding(at: path(of: orderFileName, in: directory), fileSystem: fileSystem)
        var previousDecodings: [CLISourceFileDecoding] = []
        for previousPath in options.previousPaths {
            previousDecodings.append(try decoding(at: previousPath, fileSystem: fileSystem))
        }

        let encodingFindings = (presetDecodings + [orderDecoding] + previousDecodings).compactMap(notUTF8Finding)
        guard encodingFindings.isEmpty, case .text(let order) = orderDecoding else {
            return failed(encodingFindings)
        }
        let presets = presetDecodings.compactMap(sourceFile)
        let previousFiles = previousDecodings.compactMap(sourceFile)

        let catalog = PresetCatalogValidator.validate(presets: presets, order: order)
        let previousRules = PresetCatalogValidator.validatePrevious(previousFiles)
        guard case .valid(let definitions) = catalog, case .valid(let rules) = previousRules else {
            return failed(findings(of: catalog) + findings(of: previousRules))
        }
        let generated = PresetCatalogSwiftWriter.source(catalog: definitions, previous: rules)
        try CLIInputOutputFault.attempt(.write, path: options.outputPath) { try fileSystem.writeIfChanged(generated, to: options.outputPath) }
        return CLIResult(exitCode: CLIExitCode.valid, standardOutput: "", standardError: "")
    }

    private static func failed(_ findings: [PresetCatalogFinding]) -> CLIResult {
        CLIResult(exitCode: CLIExitCode.fileFailed, standardOutput: "", standardError: findings.map { "\($0.formatted)\n" }.joined())
    }

    private static func notUTF8Finding(_ decoding: CLISourceFileDecoding) -> PresetCatalogFinding? {
        guard case .notUTF8(let finding) = decoding else { return nil }
        return finding
    }

    private static func sourceFile(_ decoding: CLISourceFileDecoding) -> PresetSourceFile? {
        guard case .text(let file) = decoding else { return nil }
        return file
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

    private static func decoding(at path: String, fileSystem: CLIFileSystem) throws(CLIInputOutputFault) -> CLISourceFileDecoding {
        let contents = try CLIInputOutputFault.attempt(.read, path: path) { try fileSystem.read(path) }
        return CLISourceFileDecoding.decode(contents, path: path)
    }

    private static func path(of name: String, in directory: String) -> String {
        (directory as NSString).appendingPathComponent(name)
    }
}
