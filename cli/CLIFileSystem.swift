import Foundation

protocol CLIFileSystem {
    func read(_ path: String) throws -> Data
    func list(_ directory: String) throws -> [String]
    func writeIfChanged(_ text: String, to path: String) throws
}
