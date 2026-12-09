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
}
