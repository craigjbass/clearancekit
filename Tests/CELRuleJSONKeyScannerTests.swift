import Testing
@testable import clearancekit

@Suite("CELRuleJSONKeyScanner element offsets")
struct CELRuleJSONKeyScannerTests {
    private func byte(at offset: Int, in text: String) -> Character {
        Character(Unicode.Scalar(Array(text.utf8)[offset]))
    }

    private let document = """
    {
      "name": "x",
      "tests": [
        {
          "path": "/a"
        },
        {
          "path": "/b"
        },
        {
          "path": "/c"
        }
      ]
    }
    """

    @Test("finds the first byte of element 0 and element 2")
    func findsElements() throws {
        let first = try #require(CELRuleJSONKeyScanner.offsetOfElement(0, inTopLevelArray: "tests", in: document))
        let third = try #require(CELRuleJSONKeyScanner.offsetOfElement(2, inTopLevelArray: "tests", in: document))
        #expect(first == 34)
        #expect(byte(at: first, in: document) == "{")
        #expect(byte(at: third, in: document) == "{")
        #expect(third == 98)
    }

    @Test("ignores a tests string inside a value")
    func ignoresStringValue() {
        let text = #"{"description": "\"tests\": [ {", "other": [ {} ]}"#
        #expect(CELRuleJSONKeyScanner.offsetOfElement(0, inTopLevelArray: "tests", in: text) == nil)
    }

    @Test("ignores a nested tests key")
    func ignoresNestedKey() throws {
        let text = #"{"tests": [ {"tests": [ {"a": 1}, {"b": 2} ]}, {"c": 3} ]}"#
        let second = try #require(CELRuleJSONKeyScanner.offsetOfElement(1, inTopLevelArray: "tests", in: text))
        #expect(second == 47)
        #expect(byte(at: second, in: text) == "{")
        #expect(CELRuleJSONKeyScanner.offsetOfElement(2, inTopLevelArray: "tests", in: text) == nil)
    }

    @Test("ignores an earlier top-level array with several elements")
    func ignoresEarlierArray() throws {
        let text = #"{"mitre":["T1","T2"],"tests":[{"a":1},{"b":2}]}"#
        #expect(CELRuleJSONKeyScanner.offsetOfElement(0, inTopLevelArray: "tests", in: text) == 30)
        #expect(CELRuleJSONKeyScanner.offsetOfElement(1, inTopLevelArray: "tests", in: text) == 38)
        #expect(CELRuleJSONKeyScanner.offsetOfElement(2, inTopLevelArray: "tests", in: text) == nil)
    }

    @Test("returns nil past the end")
    func nilPastEnd() {
        #expect(CELRuleJSONKeyScanner.offsetOfElement(3, inTopLevelArray: "tests", in: document) == nil)
    }

    @Test("counts UTF-8 bytes before the array")
    func countsUTF8Bytes() throws {
        let text = "{\"name\": \"😀\", \"tests\": [{}]}"
        let offset = try #require(CELRuleJSONKeyScanner.offsetOfElement(0, inTopLevelArray: "tests", in: text))
        #expect(byte(at: offset, in: text) == "{")
        #expect(offset == 27)
    }
}
