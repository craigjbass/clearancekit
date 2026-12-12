import Foundation

struct LocalCLIFileSystem: CLIFileSystem {
    func read(_ path: String) throws -> String {
        try String(contentsOfFile: path, encoding: .utf8)
    }

    func list(_ directory: String) throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: directory)
    }

    // Xcode reruns every step that reads the output when the file changes, so an equal file is left as it is.
    func writeIfChanged(_ text: String, to path: String) throws {
        if FileManager.default.fileExists(atPath: path), try read(path) == text { return }
        try text.write(toFile: path, atomically: true, encoding: .utf8)
    }
}

let result = CLICommand.run(arguments: Array(CommandLine.arguments.dropFirst()), fileSystem: LocalCLIFileSystem())
FileHandle.standardOutput.write(Data(result.standardOutput.utf8))
FileHandle.standardError.write(Data(result.standardError.utf8))
exit(result.exitCode)
