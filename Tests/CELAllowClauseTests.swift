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
}
