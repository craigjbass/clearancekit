enum CLICommand {
    static func run(arguments: [String], fileSystem: CLIFileSystem) -> CLIResult {
        guard let command = arguments.first else { return CLIUsage.failure() }
        let operands = Array(arguments.dropFirst())
        switch command {
        case "validate":
            return CLIValidateCommand.run(paths: operands, fileSystem: fileSystem)
        case "generate-presets":
            return CLIGeneratePresetsCommand.run(options: operands, fileSystem: fileSystem)
        default:
            return CLIUsage.failure(reason: "error: unknown command \"\(command)\".\n")
        }
    }
}
