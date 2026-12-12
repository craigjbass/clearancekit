import Foundation

struct CLIInputOutputFault: Error, Equatable {
    enum Operation: Equatable {
        case read
        case write
    }

    let message: String

    init(_ operation: Operation, path: String, error: Error) {
        message = "error: cannot \(Self.verb(operation)) \(path): \(error.localizedDescription)\n"
    }

    static func attempt<Value>(_ operation: Operation, path: String, _ body: () throws -> Value) throws(CLIInputOutputFault) -> Value {
        do {
            return try body()
        } catch {
            throw CLIInputOutputFault(operation, path: path, error: error)
        }
    }

    private static func verb(_ operation: Operation) -> String {
        switch operation {
        case .read: return "read"
        case .write: return "write"
        }
    }
}
