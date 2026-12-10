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
        let state = CELRuleListState(
            userRules: [makeDefinition(title: "User")],
            managedRules: [makeDefinition(title: "Managed")],
            compileFailures: [makeCompileFailure(title: "Broken")],
            celEngineDecides: false,
            celEngineManagement: .lockedOnByProfile,
            usesDeprecatedFAAPolicyKey: true,
            droppingUnencodableRule: { _ in }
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
        #expect(decodedState.celEngineManagement == .lockedOnByProfile)
        #expect(decodedState.usesDeprecatedFAAPolicyKey == true)
        #expect(decodedState.readiness == .configured)
    }

    @Test("a not-configured list state round trips as not configured")
    func notConfiguredStateRoundTrips() throws {
        let state = CELRuleListState(
            userRulesData: Data("[]".utf8),
            managedRulesData: Data("[]".utf8),
            compileFailuresData: Data("[]".utf8),
            celEngineDecides: true,
            celEngineManagement: .userSetting,
            usesDeprecatedFAAPolicyKey: false,
            readiness: .serviceNotConfigured
        )

        let decoded = try roundTrip(state, classes: CELRuleXPCClasses.listState)

        #expect(decoded.readiness == .serviceNotConfigured)
    }

    @Test("a rule that does not encode is dropped from the list state and reported by ID")
    func unencodableRuleIsDropped() throws {
        let kept = makeDefinition(title: "Kept")
        let unencodable = makeDefinition(title: "Unencodable", authorizationSessionDuration: .infinity)
        var droppedRuleIDs: [UUID] = []

        let state = CELRuleListState(
            userRules: [unencodable, kept],
            managedRules: [unencodable],
            compileFailures: [],
            celEngineDecides: true,
            celEngineManagement: .userSetting,
            usesDeprecatedFAAPolicyKey: false,
            droppingUnencodableRule: { droppedRuleIDs.append($0) }
        )

        #expect(try state.decodedUserRules().map(\.title) == ["Kept"])
        #expect(try state.decodedManagedRules().isEmpty)
        #expect(droppedRuleIDs == [unencodable.id, unencodable.id])
    }

    @Test("a saved outcome round trips with no field and no error text")
    func savedOutcomeRoundTrips() throws {
        let decoded = try roundTrip(CELRuleSaveOutcome(kind: .saved), classes: CELRuleXPCClasses.saveOutcome)

        #expect(decoded.kind == .saved)
        #expect(decoded.field == nil)
        #expect(decoded.errorText == nil)
    }

    @Test("a reservedRuleID outcome round trips")
    func reservedRuleIDOutcomeRoundTrips() throws {
        let decoded = try roundTrip(CELRuleSaveOutcome(kind: .reservedRuleID), classes: CELRuleXPCClasses.saveOutcome)

        #expect(decoded.kind == .reservedRuleID)
        #expect(CELRuleSaveOutcomeKind.reservedRuleID.rawValue == "reservedRuleID")
    }

    @Test("list state without the deprecation key decodes as false")
    func listStateWithoutDeprecationKeyDecodesAsFalse() throws {
        let archiver = NSKeyedArchiver(requiringSecureCoding: true)
        archiver.encode(OlderListState(), forKey: NSKeyedArchiveRootObjectKey)
        archiver.finishEncoding()

        let unarchiver = try NSKeyedUnarchiver(forReadingFrom: archiver.encodedData)
        unarchiver.setClass(CELRuleListState.self, forClassName: OlderListState.archivedClassName)
        let decoded = try #require(unarchiver.decodeObject(of: [CELRuleListState.self, NSData.self, NSString.self], forKey: NSKeyedArchiveRootObjectKey) as? CELRuleListState)

        #expect(decoded.usesDeprecatedFAAPolicyKey == false)
        #expect(decoded.readiness == .configured)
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

    private func makeDefinition(
        title: String,
        authorizationSessionDuration: TimeInterval = CELRuleDefinition.defaultAuthorizationSessionDuration
    ) -> CELRuleDefinition {
        CELRuleDefinition(
            id: UUID(),
            title: title,
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: "/tmp/**",
            appliesCondition: nil,
            evaluation: "DENY",
            authorizationSessionDuration: authorizationSessionDuration,
            tests: []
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

    // The list state of an opfilter built before the deprecation key.
    @objc(CELRuleXPCTypesCodingTestsOlderListState)
    private final class OlderListState: NSObject, NSSecureCoding {
        static let archivedClassName = "CELRuleXPCTypesCodingTestsOlderListState"
        static var supportsSecureCoding: Bool { true }

        override init() { super.init() }
        required init?(coder: NSCoder) { nil }

        func encode(with coder: NSCoder) {
            coder.encode(Data("[]".utf8) as NSData, forKey: "userRulesData")
            coder.encode(Data("[]".utf8) as NSData, forKey: "managedRulesData")
            coder.encode(Data("[]".utf8) as NSData, forKey: "compileFailuresData")
            coder.encode(true, forKey: "celEngineDecides")
            coder.encode("userSetting" as NSString, forKey: "celEngineManagement")
            coder.encode("configured" as NSString, forKey: "readiness")
        }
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
