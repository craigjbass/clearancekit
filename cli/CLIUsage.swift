enum CLIUsage {
    static let text = """
        usage: clearancekit-cli validate <file>...
               clearancekit-cli generate-presets --presets <dir> --previous <file> [--previous <file>]... --output <swift file>

        """

    static func failure(reason: String = "") -> CLIResult {
        CLIResult(exitCode: CLIExitCode.usageOrInputOutputError, standardOutput: "", standardError: reason + text)
    }
}
