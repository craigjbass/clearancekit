import Foundation
import Testing

@Suite("File operation")
struct FileOperationTests {
    @Test("one-path operations are open, unlink, create, truncate and readdir")
    func onePathOperations() {
        #expect(FileOperation.allCases.filter { $0.pathCount == .onePath } == [.open, .unlink, .create, .truncate, .readdir])
    }

    @Test("two-path operations are rename, link, copyfile, exchangedata and clone")
    func twoPathOperations() {
        #expect(FileOperation.allCases.filter { $0.pathCount == .twoPaths } == [.rename, .link, .copyfile, .exchangedata, .clone])
    }

    @Test("each operation is stored under a pinned raw value")
    func storedRawValuesArePinned() throws {
        let encoded = try FileOperation.allCases.map { operation in
            String(decoding: try JSONEncoder().encode([operation]), as: UTF8.self)
        }
        #expect(encoded == [
            #"["open"]"#, #"["rename"]"#, #"["unlink"]"#, #"["link"]"#, #"["create"]"#,
            #"["truncate"]"#, #"["copyfile"]"#, #"["readdir"]"#, #"["exchangedata"]"#, #"["clone"]"#
        ])
    }
}
