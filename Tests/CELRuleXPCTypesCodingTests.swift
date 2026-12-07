//
//  CELRuleXPCTypesCodingTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("CEL rule XPC types coding")
struct CELRuleXPCTypesCodingTests {

    @Test("save outcome and list state round trip through secure coding")
    func saveOutcomeAndListStateRoundTrip() throws {
        let outcome = CELRuleSaveOutcome(kind: .rejected, field: "evaluate", errorText: "bad")
        let state = try CELRuleListState(
            userRules: [makeDefinition(title: "User")],
            managedRules: [makeDefinition(title: "Managed")],
            compileFailures: [makeCompileFailure(title: "Broken")],
            celEngineDecides: false
        )

        let decodedOutcome = try roundTrip(outcome, classes: CELRuleXPCClasses.saveOutcome)
        let decodedState = try roundTrip(state, classes: CELRuleXPCClasses.listState)

        #expect(decodedOutcome.kind == .rejected)
        #expect(decodedOutcome.field == "evaluate")
        #expect(decodedOutcome.errorText == "bad")
        #expect(try decodedState.decodedUserRules().map(\.title) == ["User"])
        #expect(try decodedState.decodedManagedRules().map(\.title) == ["Managed"])
        #expect(try decodedState.decodedCompileFailures().map(\.title) == ["Broken"])
        #expect(decodedState.celEngineDecides == false)
    }

    @Test("a saved outcome round trips with no field and no error text")
    func savedOutcomeRoundTrips() throws {
        let decoded = try roundTrip(CELRuleSaveOutcome(kind: .saved), classes: CELRuleXPCClasses.saveOutcome)

        #expect(decoded.kind == .saved)
        #expect(decoded.field == nil)
        #expect(decoded.errorText == nil)
    }

    @Test("an outcome with an unknown kind does not decode")
    func unknownKindDoesNotDecode() throws {
        let archiver = NSKeyedArchiver(requiringSecureCoding: true)
        archiver.encode(UnknownKindOutcome(), forKey: NSKeyedArchiveRootObjectKey)
        archiver.finishEncoding()

        let unarchiver = try NSKeyedUnarchiver(forReadingFrom: archiver.encodedData)
        unarchiver.setClass(CELRuleSaveOutcome.self, forClassName: UnknownKindOutcome.archivedClassName)
        let decoded = unarchiver.decodeObject(of: CELRuleSaveOutcome.self, forKey: NSKeyedArchiveRootObjectKey)

        #expect(decoded == nil)
    }

    private func roundTrip<Object: NSObject & NSSecureCoding>(_ object: Object, classes: Set<AnyHashable>) throws -> Object {
        let archive = try NSKeyedArchiver.archivedData(withRootObject: object, requiringSecureCoding: true)
        let allowedClasses = classes.compactMap { $0 as? AnyClass }
        return try #require(try NSKeyedUnarchiver.unarchivedObject(ofClasses: allowedClasses, from: archive) as? Object)
    }

    private func makeDefinition(title: String) -> CELRuleDefinition {
        CELRuleDefinition(
            id: UUID(),
            title: title,
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: "/tmp/**",
            appliesCondition: nil,
            evaluation: "DENY",
            authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration
        )
    }

    private func makeCompileFailure(title: String) -> CELRuleCompileFailure {
        CELRuleCompileFailure(
            ruleID: UUID(),
            source: .user,
            title: title,
            appliesPath: "/tmp/**",
            errorText: "bad",
            enforcement: .deniesAllAccess
        )
    }

    @objc(CELRuleXPCTypesCodingTestsUnknownKindOutcome)
    private final class UnknownKindOutcome: NSObject, NSSecureCoding {
        static let archivedClassName = "CELRuleXPCTypesCodingTestsUnknownKindOutcome"
        static var supportsSecureCoding: Bool { true }

        override init() { super.init() }
        required init?(coder: NSCoder) { nil }

        func encode(with coder: NSCoder) {
            coder.encode("notAKind" as NSString, forKey: "kind")
        }
    }
}
