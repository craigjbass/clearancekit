//
//  CELAllowClauseTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("CEL allow clause")
struct CELAllowClauseTests {
    private static let first = ProcessSignature(teamID: "TEAM1", signingID: "com.example.a")
    private static let second = ProcessSignature(teamID: "TEAM2", signingID: "com.example.b")

    @Test("process clause wraps the evaluation")
    func processClauseWrapsEvaluation() {
        let result = CELAllowClause.allowingProcess(signature: Self.first, in: "DENY")

        #expect(result == #"process.signature in ["TEAM1:com.example.a"] ? ALLOW : (DENY)"#)
    }

    @Test("second process signature joins the list")
    func secondProcessSignatureJoinsList() {
        let once = CELAllowClause.allowingProcess(signature: Self.first, in: "DENY")

        let result = CELAllowClause.allowingProcess(signature: Self.second, in: once)

        #expect(result == #"process.signature in ["TEAM1:com.example.a", "TEAM2:com.example.b"] ? ALLOW : (DENY)"#)
    }

    @Test("ancestor clause wraps the evaluation")
    func ancestorClauseWrapsEvaluation() {
        let result = CELAllowClause.allowingAncestor(signature: Self.first, in: "DENY")

        #expect(result == #"process.ancestors.exists(ancestor, ancestor.signature in ["TEAM1:com.example.a"]) ? ALLOW : (DENY)"#)
    }

    @Test("second ancestor signature joins the list")
    func secondAncestorSignatureJoinsList() {
        let once = CELAllowClause.allowingAncestor(signature: Self.first, in: "DENY")

        let result = CELAllowClause.allowingAncestor(signature: Self.second, in: once)

        #expect(result == #"process.ancestors.exists(ancestor, ancestor.signature in ["TEAM1:com.example.a", "TEAM2:com.example.b"]) ? ALLOW : (DENY)"#)
    }

    @Test("result compiles")
    func resultCompiles() {
        let process = CELAllowClause.allowingProcess(signature: Self.second, in: CELAllowClause.allowingProcess(signature: Self.first, in: "DENY"))
        let ancestor = CELAllowClause.allowingAncestor(signature: Self.second, in: CELAllowClause.allowingAncestor(signature: Self.first, in: process))

        for source in [process, ancestor] {
            guard case .success = CELCompiler.compile(source, expecting: .decision) else {
                Issue.record("\(source) does not compile")
                continue
            }
        }
    }

    @Test("a clause the user typed with extra spaces gets the signature in its list")
    func userTypedClauseWithSpacesJoinsList() {
        let typed = #"process.signature in [ "TEAM1:com.example.a" ]   ?  ALLOW :   DENY"#

        let result = CELAllowClause.allowingProcess(signature: Self.second, in: typed)

        #expect(result == #"process.signature in ["TEAM1:com.example.a", "TEAM2:com.example.b"] ? ALLOW : DENY"#)
    }

    @Test("a signature that is already in the list leaves the evaluation unchanged")
    func listedSignatureLeavesEvaluationUnchanged() {
        let once = CELAllowClause.allowingProcess(signature: Self.first, in: "DENY")

        #expect(CELAllowClause.allowingProcess(signature: Self.first, in: once) == once)
    }

    @Test("a process clause in front of an ancestor clause wraps it")
    func processClauseWrapsAncestorClause() {
        let ancestor = CELAllowClause.allowingAncestor(signature: Self.first, in: "DENY")

        let result = CELAllowClause.allowingProcess(signature: Self.second, in: ancestor)

        #expect(result == #"process.signature in ["TEAM2:com.example.b"] ? ALLOW : (process.ancestors.exists(ancestor, ancestor.signature in ["TEAM1:com.example.a"]) ? ALLOW : (DENY))"#)
    }

    @Test("a list with an entry that is not a string is wrapped, not changed")
    func nonStringListIsWrapped() {
        let evaluation = #"process.signature in ["TEAM1:com.example.a", 1] ? ALLOW : DENY"#

        let result = CELAllowClause.allowingProcess(signature: Self.second, in: evaluation)

        #expect(result == #"process.signature in ["TEAM2:com.example.b"] ? ALLOW : (process.signature in ["TEAM1:com.example.a", 1] ? ALLOW : DENY)"#)
    }

    @Test("the signature text is quoted as a CEL string literal")
    func signatureTextIsQuoted() {
        let signature = ProcessSignature(teamID: "TEAM1", signingID: "com.example.\"quoted\"")

        let result = CELAllowClause.allowingProcess(signature: signature, in: "DENY")

        #expect(result == #"process.signature in ["TEAM1:com.example.\"quoted\""] ? ALLOW : (DENY)"#)
    }
    // MARK: translated rule with the default responsible process checks

    private static let webKitService = CELProcessFacts(path: "/System/WebKit.xpc", teamID: appleTeamID, signingID: "com.apple.WebKit.WebContent")
    private static let allowedApp = CELProcessFacts(path: "/Applications/A.app", teamID: "TEAM1", signingID: "com.example.a")
    private static let stranger = CELProcessFacts(path: "/Applications/S.app", teamID: "TEAM9", signingID: "com.example.stranger")

    private static var translatedEvaluation: String {
        FAARuleTranslator.definition(for: FAARule(protectedPathPrefix: "/a")).evaluation
    }

    private static var translatedSelection: String {
        let suffix = " ? (responsible == null ? DENY : DENY) : DENY"
        let evaluation = translatedEvaluation
        precondition(evaluation.hasSuffix(suffix))
        return String(evaluation.dropLast(suffix.count))
    }

    private func compiled(_ evaluation: String) throws -> CELCompiledProgram {
        guard case .success(let program) = CELCompiler.compile(evaluation, expecting: .decision) else {
            Issue.record("\(evaluation) does not compile")
            throw CELAllowClauseTestFailure.doesNotCompile
        }
        return program
    }

    private func readsResponsibleOnlyWhenProcessMatches(_ program: CELCompiledProgram) -> Bool {
        guard case .whenProcessMatches = program.responsibleRead else { return false }
        return true
    }

    private func decision(of program: CELCompiledProgram, process: CELProcessFacts, responsible: CELProcessFacts?) -> CELValue? {
        let context = CELEvaluationContext(
            path: "/a/file",
            access: .read,
            operation: "open",
            process: process,
            processAncestors: { [] },
            responsible: { responsible },
            responsibleAncestors: { [] }
        )
        guard case .success(let value) = program.expression.evaluate(context) else { return nil }
        return value
    }

    @Test("a process allow on a translated rule goes into the else branch of the responsible guard")
    func processAllowGoesIntoElseBranchOfGuard() throws {
        let result = CELAllowClause.allowingProcess(signature: Self.first, in: Self.translatedEvaluation)

        #expect(result == "\(Self.translatedSelection) ? (responsible == null ? DENY : DENY) : (process.signature in [\"TEAM1:com.example.a\"] ? ALLOW : (DENY))")
        let program = try compiled(result)
        #expect(readsResponsibleOnlyWhenProcessMatches(program))
        #expect(decision(of: program, process: Self.allowedApp, responsible: nil) == .decision(.allow))
        #expect(decision(of: program, process: Self.stranger, responsible: nil) == .decision(.deny))
        #expect(decision(of: program, process: Self.webKitService, responsible: Self.allowedApp) == .decision(.deny))
    }

    @Test("a second process allow on a translated rule joins the list in the else branch")
    func secondProcessAllowJoinsListInElseBranch() {
        let once = CELAllowClause.allowingProcess(signature: Self.first, in: Self.translatedEvaluation)

        let result = CELAllowClause.allowingProcess(signature: Self.second, in: once)

        #expect(result == "\(Self.translatedSelection) ? (responsible == null ? DENY : DENY) : (process.signature in [\"TEAM1:com.example.a\", \"TEAM2:com.example.b\"] ? ALLOW : (DENY))")
    }

    @Test("an ancestor allow on a translated rule goes into the else branch of the responsible guard")
    func ancestorAllowGoesIntoElseBranchOfGuard() throws {
        let result = CELAllowClause.allowingAncestor(signature: Self.first, in: Self.translatedEvaluation)

        #expect(result == "\(Self.translatedSelection) ? (responsible == null ? DENY : DENY) : (process.ancestors.exists(ancestor, ancestor.signature in [\"TEAM1:com.example.a\"]) ? ALLOW : (DENY))")
        #expect(readsResponsibleOnlyWhenProcessMatches(try compiled(result)))
    }

    @Test("a responsible process allow on a translated rule goes into the responsible branch")
    func responsibleAllowGoesIntoResponsibleBranch() throws {
        let edit = CELAllowClause.allowingResponsibleProcess(signature: Self.first, in: Self.translatedEvaluation)

        let expected = "\(Self.translatedSelection) ? (responsible == null ? DENY : responsible.signature in [\"TEAM1:com.example.a\"] ? ALLOW : (DENY)) : DENY"
        #expect(edit == .edited(expected))
        let program = try compiled(expected)
        #expect(readsResponsibleOnlyWhenProcessMatches(program))
        #expect(decision(of: program, process: Self.webKitService, responsible: Self.allowedApp) == .decision(.allow))
        #expect(decision(of: program, process: Self.webKitService, responsible: Self.stranger) == .decision(.deny))
        #expect(decision(of: program, process: Self.webKitService, responsible: nil) == .decision(.deny))
        #expect(decision(of: program, process: Self.allowedApp, responsible: nil) == .decision(.deny))
    }

    @Test("a second responsible process allow joins the list in the responsible branch")
    func secondResponsibleAllowJoinsList() {
        guard case .edited(let once) = CELAllowClause.allowingResponsibleProcess(signature: Self.first, in: Self.translatedEvaluation) else {
            Issue.record("the first responsible process allow is not offered")
            return
        }

        let edit = CELAllowClause.allowingResponsibleProcess(signature: Self.second, in: once)

        #expect(edit == .edited("\(Self.translatedSelection) ? (responsible == null ? DENY : responsible.signature in [\"TEAM1:com.example.a\", \"TEAM2:com.example.b\"] ? ALLOW : (DENY)) : DENY"))
    }

    @Test("a responsible ancestor allow on a translated rule goes into the responsible branch")
    func responsibleAncestorAllowGoesIntoResponsibleBranch() throws {
        let edit = CELAllowClause.allowingResponsibleAncestor(signature: Self.first, in: Self.translatedEvaluation)

        let expected = "\(Self.translatedSelection) ? (responsible == null ? DENY : responsible.ancestors.exists(ancestor, ancestor.signature in [\"TEAM1:com.example.a\"]) ? ALLOW : (DENY)) : DENY"
        #expect(edit == .edited(expected))
        #expect(readsResponsibleOnlyWhenProcessMatches(try compiled(expected)))
    }

    @Test("a process allow and a responsible process allow on one translated rule keep the guard conditional")
    func processAndResponsibleAllowsKeepGuardConditional() throws {
        let processAllowed = CELAllowClause.allowingProcess(signature: Self.first, in: Self.translatedEvaluation)

        let edit = CELAllowClause.allowingResponsibleProcess(signature: Self.second, in: processAllowed)

        let expected = "\(Self.translatedSelection) ? (responsible == null ? DENY : responsible.signature in [\"TEAM2:com.example.b\"] ? ALLOW : (DENY)) : (process.signature in [\"TEAM1:com.example.a\"] ? ALLOW : (DENY))"
        #expect(edit == .edited(expected))
        #expect(readsResponsibleOnlyWhenProcessMatches(try compiled(expected)))
    }

    @Test("a responsible process allow on a hand-written top-level shape is not offered",
          arguments: [
              "responsible == null ? DENY : ALLOW",
              "DENY",
              "process.team_id == \"T\" ? (responsible == null ? ALLOW : DENY) : DENY",
          ])
    func responsibleAllowOnOtherShapeIsNotOffered(evaluation: String) {
        #expect(CELAllowClause.allowingResponsibleProcess(signature: Self.first, in: evaluation) == .notOffered)
        #expect(CELAllowClause.allowingResponsibleAncestor(signature: Self.first, in: evaluation) == .notOffered)
    }

    @Test("a process allow on a hand-written top-level shape that reads responsible goes in front")
    func processAllowOnOtherShapeGoesInFront() {
        let result = CELAllowClause.allowingProcess(signature: Self.first, in: "responsible == null ? DENY : ALLOW")

        #expect(result == #"process.signature in ["TEAM1:com.example.a"] ? ALLOW : (responsible == null ? DENY : ALLOW)"#)
    }

    @Test("a signature already in the responsible branch list leaves the evaluation unchanged")
    func listedResponsibleSignatureLeavesEvaluationUnchanged() {
        guard case .edited(let once) = CELAllowClause.allowingResponsibleProcess(signature: Self.first, in: Self.translatedEvaluation) else {
            Issue.record("the first responsible process allow is not offered")
            return
        }

        #expect(CELAllowClause.allowingResponsibleProcess(signature: Self.first, in: once) == .edited(once))
    }
}

private enum CELAllowClauseTestFailure: Error {
    case doesNotCompile
}
