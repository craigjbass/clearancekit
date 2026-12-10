//
//  CELAllowClause.swift
//  clearancekit
//
//  Puts an allow clause for one signature in front of a CEL rule evaluation.
//

import Foundation

enum CELAllowClause {
    static func allowingProcess(signature: ProcessSignature, in evaluation: String) -> String {
        allowing(signature, for: .process, in: evaluation)
    }

    static func allowingAncestor(signature: ProcessSignature, in evaluation: String) -> String {
        allowing(signature, for: .ancestor, in: evaluation)
    }

    private enum Subject {
        case process
        case ancestor
    }

    private struct ExistingClause {
        let signatures: [String]
        let otherwise: String
    }

    private enum SourceText {
        static let process = "process"
        static let ancestor = "ancestor"
        static let ancestors = "ancestors"
        static let signature = "signature"
        static let exists = "exists"
        static let allow = "ALLOW"
    }

    // When the evaluation already starts with the same clause, the signature
    // joins its list, so the evaluation does not nest one level deeper for each
    // allow and the parser depth limit is not reached.
    private static func allowing(_ signature: ProcessSignature, for subject: Subject, in evaluation: String) -> String {
        let signatureText = signature.description
        guard let existing = existingClause(for: subject, in: evaluation) else {
            return clause(for: subject, listing: [signatureText], otherwise: "(\(evaluation))")
        }
        guard !existing.signatures.contains(signatureText) else { return evaluation }
        return clause(for: subject, listing: existing.signatures + [signatureText], otherwise: existing.otherwise)
    }

    private static func clause(for subject: Subject, listing signatures: [String], otherwise: String) -> String {
        let list = signatures.map { CELStringLiteral.quoted($0) }.joined(separator: ", ")
        switch subject {
        case .process:
            return "\(SourceText.process).\(SourceText.signature) in [\(list)] ? \(SourceText.allow) : \(otherwise)"
        case .ancestor:
            let ancestor = SourceText.ancestor
            return "\(SourceText.process).\(SourceText.ancestors).\(SourceText.exists)(\(ancestor), \(ancestor).\(SourceText.signature) in [\(list)]) ? \(SourceText.allow) : \(otherwise)"
        }
    }

    private static func existingClause(for subject: Subject, in evaluation: String) -> ExistingClause? {
        guard case .success(let syntax) = CELParser.parse(evaluation),
              case .conditional(let condition, .identifier(SourceText.allow, let allowLocation), _, _) = syntax,
              let signatures = listedSignatures(in: condition, for: subject),
              let otherwise = textAfterColon(following: allowLocation, in: evaluation) else {
            return nil
        }
        return ExistingClause(signatures: signatures, otherwise: otherwise)
    }

    private static func listedSignatures(in condition: CELSyntax, for subject: Subject) -> [String]? {
        switch subject {
        case .process:
            return signatureMembership(in: condition, on: SourceText.process)
        case .ancestor:
            guard case .call(.some(let target), SourceText.exists, let arguments, _) = condition,
                  isField(SourceText.ancestors, of: SourceText.process, target),
                  arguments.count == 2,
                  case .identifier(SourceText.ancestor, _) = arguments[0] else {
                return nil
            }
            return signatureMembership(in: arguments[1], on: SourceText.ancestor)
        }
    }

    private static func signatureMembership(in syntax: CELSyntax, on variable: String) -> [String]? {
        guard case .binary(.in, let field, .list(let items, _), _) = syntax,
              isField(SourceText.signature, of: variable, field) else {
            return nil
        }
        let signatures = items.compactMap { stringLiteral($0) }
        guard signatures.count == items.count else { return nil }
        return signatures
    }

    private static func isField(_ name: String, of variable: String, _ syntax: CELSyntax) -> Bool {
        guard case .select(.identifier(let identifier, _), let field, _) = syntax else { return false }
        return identifier == variable && field == name
    }

    private static func stringLiteral(_ syntax: CELSyntax) -> String? {
        guard case .literal(.string(let text), _) = syntax else { return nil }
        return text
    }

    // The else branch of the top-level conditional runs to the end of the
    // source, so its text is everything after the colon that follows ALLOW.
    private static func textAfterColon(following allowLocation: CELSourceLocation, in evaluation: String) -> String? {
        guard case .success(let tokens) = CELLexer.tokens(of: evaluation),
              let allowIndex = tokens.firstIndex(where: { $0.location.offset == allowLocation.offset }),
              tokens.index(after: allowIndex) < tokens.endIndex else {
            return nil
        }
        let colon = tokens[tokens.index(after: allowIndex)]
        guard colon.kind == .colon else { return nil }
        let scalars = Array(evaluation.unicodeScalars)
        var text = String.UnicodeScalarView()
        text.append(contentsOf: scalars[(colon.location.offset + 1)...])
        return String(text).trimmingCharacters(in: .whitespacesAndNewlines)
    }
}
