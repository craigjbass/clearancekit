//
//  CELAllowClause.swift
//  clearancekit
//
//  Puts an allow clause for one signature into a CEL rule evaluation.
//

import Foundation

enum CELAllowClauseEdit: Equatable {
    case edited(String)
    case notOffered
}

// FAARuleTranslator writes the responsible process checks as the guard shape
// `c ? (responsible == null ? DENY : R) : b`. CELResponsibleRead keeps the
// decision cache on for the processes that do not match `c` only while `b`
// does not read `responsible`. A clause in front of the guard makes `b` read
// `responsible`, so on the guard shape a process clause goes into `b` and a
// responsible process clause goes into `R`.
enum CELAllowClause {
    static func allowingProcess(signature: ProcessSignature, in evaluation: String) -> String {
        allowingCheckedProcess(signature, reach: .itself, in: evaluation)
    }

    static func allowingAncestor(signature: ProcessSignature, in evaluation: String) -> String {
        allowingCheckedProcess(signature, reach: .anyAncestor, in: evaluation)
    }

    static func allowingResponsibleProcess(signature: ProcessSignature, in evaluation: String) -> CELAllowClauseEdit {
        allowingResponsible(signature, reach: .itself, in: evaluation)
    }

    static func allowingResponsibleAncestor(signature: ProcessSignature, in evaluation: String) -> CELAllowClauseEdit {
        allowingResponsible(signature, reach: .anyAncestor, in: evaluation)
    }

    private enum Reach {
        case itself
        case anyAncestor
    }

    private struct Subject {
        let variable: String
        let reach: Reach
    }

    private struct ExistingClause {
        let signatures: [String]
        let otherwise: String
    }

    private struct ConditionalText {
        let condition: String
        let whenTrue: String
        let whenFalse: String
    }

    private enum SourceText {
        static let process = "process"
        static let responsible = "responsible"
        static let ancestor = "ancestor"
        static let ancestors = "ancestors"
        static let signature = "signature"
        static let exists = "exists"
        static let allow = "ALLOW"
        static let deny = "DENY"
    }

    private static func allowingCheckedProcess(_ signature: ProcessSignature, reach: Reach, in evaluation: String) -> String {
        let subject = Subject(variable: SourceText.process, reach: reach)
        guard hasResponsibleGuardShape(evaluation), let parts = conditionalParts(of: evaluation) else {
            return allowingAtTop(signature, for: subject, in: evaluation)
        }
        let otherwise = strippingEnclosingParentheses(parts.whenFalse)
        let allowed = allowingAtTop(signature, for: subject, in: otherwise)
        guard allowed != otherwise else { return evaluation }
        return "\(parts.condition) ? \(parts.whenTrue) : (\(allowed))"
    }

    private static func allowingResponsible(_ signature: ProcessSignature, reach: Reach, in evaluation: String) -> CELAllowClauseEdit {
        guard hasResponsibleGuardShape(evaluation),
              let parts = conditionalParts(of: evaluation) else {
            return .notOffered
        }
        let responsibleBranch = strippingEnclosingParentheses(parts.whenTrue)
        guard isNullResponsibleDenial(responsibleBranch),
              let branchParts = conditionalParts(of: responsibleBranch) else {
            return .notOffered
        }
        let subject = Subject(variable: SourceText.responsible, reach: reach)
        let allowed = allowingAtTop(signature, for: subject, in: branchParts.whenFalse)
        guard allowed != branchParts.whenFalse else { return .edited(evaluation) }
        let branch = "\(branchParts.condition) ? \(branchParts.whenTrue) : \(allowed)"
        return .edited("\(parts.condition) ? (\(branch)) : \(parts.whenFalse)")
    }

    // CELResponsibleRead reads responsible only where the guard is true
    // exactly when the evaluation has the guard shape.
    private static func hasResponsibleGuardShape(_ evaluation: String) -> Bool {
        guard case .success(let program) = CELCompiler.compile(evaluation, expecting: .decision),
              case .whenProcessMatches = program.responsibleRead else {
            return false
        }
        return true
    }

    private static func isNullResponsibleDenial(_ branch: String) -> Bool {
        guard case .success(let syntax) = CELParser.parse(branch),
              case .conditional(.binary(.equal, .identifier(SourceText.responsible, _), .literal(.null, _), _), .identifier(SourceText.deny, _), _, _) = syntax else {
            return false
        }
        return true
    }

    // When the evaluation already starts with the same clause, the signature
    // joins its list, so the evaluation does not nest one level deeper for each
    // allow and the parser depth limit is not reached.
    private static func allowingAtTop(_ signature: ProcessSignature, for subject: Subject, in evaluation: String) -> String {
        let signatureText = signature.description
        guard let existing = existingClause(for: subject, in: evaluation) else {
            return clause(for: subject, listing: [signatureText], otherwise: "(\(evaluation))")
        }
        guard !existing.signatures.contains(signatureText) else { return evaluation }
        return clause(for: subject, listing: existing.signatures + [signatureText], otherwise: existing.otherwise)
    }

    private static func clause(for subject: Subject, listing signatures: [String], otherwise: String) -> String {
        let list = signatures.map { CELStringLiteral.quoted($0) }.joined(separator: ", ")
        switch subject.reach {
        case .itself:
            return "\(subject.variable).\(SourceText.signature) in [\(list)] ? \(SourceText.allow) : \(otherwise)"
        case .anyAncestor:
            let ancestor = SourceText.ancestor
            return "\(subject.variable).\(SourceText.ancestors).\(SourceText.exists)(\(ancestor), \(ancestor).\(SourceText.signature) in [\(list)]) ? \(SourceText.allow) : \(otherwise)"
        }
    }

    private static func existingClause(for subject: Subject, in evaluation: String) -> ExistingClause? {
        guard case .success(let syntax) = CELParser.parse(evaluation),
              case .conditional(let condition, .identifier(SourceText.allow, _), _, _) = syntax,
              let signatures = listedSignatures(in: condition, for: subject),
              let parts = conditionalParts(of: evaluation) else {
            return nil
        }
        return ExistingClause(signatures: signatures, otherwise: parts.whenFalse)
    }

    private static func listedSignatures(in condition: CELSyntax, for subject: Subject) -> [String]? {
        switch subject.reach {
        case .itself:
            return signatureMembership(in: condition, on: subject.variable)
        case .anyAncestor:
            guard case .call(.some(let target), SourceText.exists, let arguments, _) = condition,
                  isField(SourceText.ancestors, of: subject.variable, target),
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

    // Splits the source of a top-level conditional at its question mark and
    // at the colon that pairs with it. A nested conditional inside the true
    // branch pairs its own question mark and colon first. The false branch
    // runs to the end of the source.
    private static func conditionalParts(of source: String) -> ConditionalText? {
        guard case .success(.conditional(_, _, _, let questionLocation)) = CELParser.parse(source),
              case .success(let tokens) = CELLexer.tokens(of: source),
              let questionIndex = tokens.firstIndex(where: { $0.location.offset == questionLocation.offset }),
              let colonOffset = pairedColonOffset(after: questionIndex, in: tokens) else {
            return nil
        }
        let scalars = Array(source.unicodeScalars)
        return ConditionalText(
            condition: text(of: scalars[..<questionLocation.offset]),
            whenTrue: text(of: scalars[(questionLocation.offset + 1)..<colonOffset]),
            whenFalse: text(of: scalars[(colonOffset + 1)...])
        )
    }

    private static func pairedColonOffset(after questionIndex: Int, in tokens: [CELToken]) -> Int? {
        var openQuestions = 0
        for token in tokens[(questionIndex + 1)...] {
            switch token.kind {
            case .question:
                openQuestions += 1
            case .colon where openQuestions == 0:
                return token.location.offset
            case .colon:
                openQuestions -= 1
            default:
                continue
            }
        }
        return nil
    }

    private static func strippingEnclosingParentheses(_ source: String) -> String {
        guard case .success(let tokens) = CELLexer.tokens(of: source),
              let first = tokens.first, first.kind == .leftParen,
              let closingIndex = closingParenthesisIndex(in: tokens),
              tokens.index(after: closingIndex) < tokens.endIndex,
              tokens[tokens.index(after: closingIndex)].kind == .end else {
            return source
        }
        let scalars = Array(source.unicodeScalars)
        let inner = text(of: scalars[(first.location.offset + 1)..<tokens[closingIndex].location.offset])
        return strippingEnclosingParentheses(inner)
    }

    private static func closingParenthesisIndex(in tokens: [CELToken]) -> Int? {
        var openParentheses = 0
        for (index, token) in tokens.enumerated() {
            switch token.kind {
            case .leftParen:
                openParentheses += 1
            case .rightParen:
                openParentheses -= 1
                if openParentheses == 0 { return index }
            default:
                continue
            }
        }
        return nil
    }

    private static func text(of scalars: ArraySlice<Unicode.Scalar>) -> String {
        var view = String.UnicodeScalarView()
        view.append(contentsOf: scalars)
        return String(view).trimmingCharacters(in: .whitespacesAndNewlines)
    }
}
