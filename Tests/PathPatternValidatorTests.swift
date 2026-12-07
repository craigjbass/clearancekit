import Testing

@Suite("Path pattern validator")
struct PathPatternValidatorTests {
    @Test("accepts absolute patterns with wildcards", arguments: ["/etc/pam.d", "/Users/*/Library/**", "/tmp/a?c", "/etc/pam.d/", "/etc/ssh/"])
    func acceptsValid(pattern: String) {
        #expect(PathPatternValidator.validity(of: pattern) == .valid)
    }

    @Test("rejects the empty pattern")
    func rejectsEmpty() {
        #expect(PathPatternValidator.validity(of: "") == .invalid(.empty))
    }

    @Test("rejects a relative pattern")
    func rejectsRelative() {
        #expect(PathPatternValidator.validity(of: "etc/pam.d") == .invalid(.notAbsolute))
    }

    @Test("rejects empty components", arguments: ["/", "//etc", "/etc//pam.d", "/etc/ssh//"])
    func rejectsEmptyComponents(pattern: String) {
        #expect(PathPatternValidator.validity(of: pattern) == .invalid(.emptyComponent))
    }
}
