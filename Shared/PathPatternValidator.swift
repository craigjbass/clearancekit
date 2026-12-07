enum PathPatternError: Error, Equatable, Sendable {
    case empty
    case notAbsolute
    case emptyComponent
}

enum PathPatternValidity: Equatable, Sendable {
    case valid
    case invalid(PathPatternError)
}

enum PathPatternValidator {
    static func validity(of pattern: String) -> PathPatternValidity {
        guard !pattern.isEmpty else { return .invalid(.empty) }
        let components = pattern.split(separator: "/", omittingEmptySubsequences: false)
        guard components.first?.isEmpty == true else { return .invalid(.notAbsolute) }
        let namedComponents = components.dropFirst()
        let hasSingleTrailingSlash = namedComponents.count > 1 && namedComponents.last?.isEmpty == true
        let checkedComponents = hasSingleTrailingSlash ? namedComponents.dropLast() : namedComponents
        guard checkedComponents.allSatisfy({ !$0.isEmpty }) else { return .invalid(.emptyComponent) }
        return .valid
    }
}
