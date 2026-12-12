import Foundation

struct LocalCLIFileSystem: CLIFileSystem {
    func read(_ path: String) throws -> Data {
        try Data(contentsOf: URL(fileURLWithPath: path))
    }

    func list(_ directory: String) throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: directory)
    }

    // Xcode reruns every step that reads the output when the file changes, so equal bytes are left as they are.
    // An output that is absent or cannot be read counts as changed, and the write reports any real fault.
    func writeIfChanged(_ text: String, to path: String) throws {
        let contents = Data(text.utf8)
        let present = try? Data(contentsOf: URL(fileURLWithPath: path))
        guard present != contents else { return }
        try contents.write(to: URL(fileURLWithPath: path), options: .atomic)
    }
}

let result = CLICommand.run(arguments: Array(CommandLine.arguments.dropFirst()), fileSystem: LocalCLIFileSystem())
FileHandle.standardOutput.write(Data(result.standardOutput.utf8))
FileHandle.standardError.write(Data(result.standardError.utf8))
exit(result.exitCode)
