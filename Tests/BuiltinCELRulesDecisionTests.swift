import Foundation
import Testing

@Suite("Built-in CEL rule decisions")
struct BuiltinCELRulesDecisionTests {
    private static let storageRuleID = UUID(uuidString: "5DCEA92F-C4FB-4D5D-9E56-FD36D8F330DF")!
    private static let pamRuleID = UUID(uuidString: "A5816D31-EF55-4B7C-AF20-689D7AC3EF1A")!
    private static let storageFile = "/Library/Application Support/clearancekit/rules.db"
    private static let pamFile = "/etc/pam.d/sudo"

    private static let clearancekitService = CELProcessFacts(path: "/Library/SystemExtensions/opfilter", teamID: clearancekitTeamID, signingID: XPCConstants.serviceName)
    private static let installer = CELProcessFacts(path: "/usr/sbin/installer", teamID: appleTeamID, signingID: "com.apple.installer")
    private static let stranger = CELProcessFacts(path: "/tmp/stranger", teamID: "TEAMSTRANG", signingID: "com.example.stranger")

    private enum ExpectedDecision: Equatable {
        case noRuleApplies
        case allow(ruleID: UUID, checkedProcess: CELCheckedProcess)
        case deny(ruleID: UUID, checkedProcess: CELCheckedProcess)

        init(_ decision: CELPolicyDecision) {
            switch decision {
            case .noRuleApplies:
                self = .noRuleApplies
            case .decided(let verdict):
                switch verdict.decision {
                case .allow: self = .allow(ruleID: verdict.rule.id, checkedProcess: verdict.checkedProcess)
                case .deny: self = .deny(ruleID: verdict.rule.id, checkedProcess: verdict.checkedProcess)
                case .requireAuthorization: preconditionFailure("No built-in rule asks for Touch ID: \(decision)")
                }
            case .failed:
                preconditionFailure("A built-in rule failed: \(decision)")
            }
        }
    }

    private static func decide(path: String, access: CELAccessKind, process: CELProcessFacts, responsible: CELProcessFacts?) -> ExpectedDecision {
        let deciding = CELDecidingPolicy(CELPolicySources(builtinRules: builtinCELRules, managedRules: [], userRules: []))
        let request = CELPolicyRequest(
            path: path,
            secondaryPath: nil,
            reach: .singlePath,
            access: access,
            operation: "open",
            process: process,
            responsible: responsible,
            processAncestors: { [] },
            responsibleAncestors: { [] }
        )
        return ExpectedDecision(deciding.policy.decide(request))
    }

    private static func webKitService(_ signature: ProcessSignature) -> CELProcessFacts {
        CELProcessFacts(path: "/System/Library/Frameworks/WebKit.framework/\(signature.signingID)", teamID: signature.teamID, signingID: signature.signingID)
    }

    @Test("the built-in rules keep the IDs of the FAARule built-in rules")
    func builtinRulesKeepIDs() {
        #expect(builtinCELRules.map(\.id) == [Self.storageRuleID, Self.pamRuleID])
    }

    @Test("the built-in rules protect the policy storage folder and the PAM configuration")
    func builtinRulesApplyPaths() {
        #expect(builtinCELRules.map(\.appliesPath) == ["/Library/Application Support/clearancekit", "/etc/pam.d"])
        #expect(builtinCELRules.map(\.appliesCondition) == [nil, "access == WRITE"])
    }

    @Test("the built-in rules compile")
    func builtinRulesCompile() {
        #expect(CELDecidingPolicy(CELPolicySources(builtinRules: builtinCELRules, managedRules: [], userRules: [])).compileFailures == [])
    }

    @Test("each built-in rule has a title and a description", arguments: builtinCELRules)
    func builtinRuleDescribesItself(definition: CELRuleDefinition) {
        #expect(definition.title != definition.appliesPath)
        #expect(!definition.ruleDescription.isEmpty)
    }

    @Test("only the ClearanceKit system extension opens the policy storage")
    func storageAllowsOnlyTheService() {
        for access in [CELAccessKind.read, .write] {
            #expect(Self.decide(path: Self.storageFile, access: access, process: Self.clearancekitService, responsible: nil) == .allow(ruleID: Self.storageRuleID, checkedProcess: .itself))
            #expect(Self.decide(path: Self.storageFile, access: access, process: Self.installer, responsible: nil) == .deny(ruleID: Self.storageRuleID, checkedProcess: .itself))
            #expect(Self.decide(path: Self.storageFile, access: access, process: Self.stranger, responsible: Self.clearancekitService) == .deny(ruleID: Self.storageRuleID, checkedProcess: .itself))
        }
    }

    @Test("only Apple installer, software update and MDM processes write the PAM configuration")
    func pamAllowsOnlyAppleInstallers() {
        for signingID in ["com.apple.installer", "com.apple.SoftwareUpdateAgent", "com.apple.mdmclient", "com.apple.packagekit"] {
            let process = CELProcessFacts(path: "/usr/libexec/\(signingID)", teamID: appleTeamID, signingID: signingID)
            #expect(Self.decide(path: Self.pamFile, access: .write, process: process, responsible: nil) == .allow(ruleID: Self.pamRuleID, checkedProcess: .itself))
        }
        #expect(Self.decide(path: Self.pamFile, access: .write, process: Self.clearancekitService, responsible: nil) == .deny(ruleID: Self.pamRuleID, checkedProcess: .itself))
        #expect(Self.decide(path: Self.pamFile, access: .write, process: Self.stranger, responsible: Self.installer) == .deny(ruleID: Self.pamRuleID, checkedProcess: .itself))
    }

    @Test("a read of the PAM configuration and an access outside both rules apply no rule")
    func readsOfPAMApplyNoRule() {
        #expect(Self.decide(path: Self.pamFile, access: .read, process: Self.stranger, responsible: nil) == .noRuleApplies)
        #expect(Self.decide(path: "/tmp/file", access: .write, process: Self.stranger, responsible: nil) == .noRuleApplies)
    }

    // A WebKit service process opens files for the app that started it, so
    // each built-in rule decides on the responsible process.
    @Test("a WebKit service process opens the policy storage only for the ClearanceKit system extension")
    func storageChecksResponsibleOfWebKitService() {
        for signature in defaultResponsibleProcessChecks {
            let service = Self.webKitService(signature)
            for access in [CELAccessKind.read, .write] {
                #expect(Self.decide(path: Self.storageFile, access: access, process: service, responsible: Self.clearancekitService) == .allow(ruleID: Self.storageRuleID, checkedProcess: .responsible(Self.clearancekitService)))
                #expect(Self.decide(path: Self.storageFile, access: access, process: service, responsible: Self.installer) == .deny(ruleID: Self.storageRuleID, checkedProcess: .responsible(Self.installer)))
                #expect(Self.decide(path: Self.storageFile, access: access, process: service, responsible: Self.stranger) == .deny(ruleID: Self.storageRuleID, checkedProcess: .responsible(Self.stranger)))
                #expect(Self.decide(path: Self.storageFile, access: access, process: service, responsible: nil) == .deny(ruleID: Self.storageRuleID, checkedProcess: .unknownResponsible))
            }
        }
    }

    @Test("a WebKit service process writes the PAM configuration only for an Apple installer")
    func pamChecksResponsibleOfWebKitService() {
        for signature in defaultResponsibleProcessChecks {
            let service = Self.webKitService(signature)
            #expect(Self.decide(path: Self.pamFile, access: .write, process: service, responsible: Self.installer) == .allow(ruleID: Self.pamRuleID, checkedProcess: .responsible(Self.installer)))
            #expect(Self.decide(path: Self.pamFile, access: .write, process: service, responsible: Self.clearancekitService) == .deny(ruleID: Self.pamRuleID, checkedProcess: .responsible(Self.clearancekitService)))
            #expect(Self.decide(path: Self.pamFile, access: .write, process: service, responsible: Self.stranger) == .deny(ruleID: Self.pamRuleID, checkedProcess: .responsible(Self.stranger)))
            #expect(Self.decide(path: Self.pamFile, access: .write, process: service, responsible: nil) == .deny(ruleID: Self.pamRuleID, checkedProcess: .unknownResponsible))
            #expect(Self.decide(path: Self.pamFile, access: .read, process: service, responsible: Self.stranger) == .noRuleApplies)
        }
    }

    @Test("the WebKit service list is the six WebKit service processes")
    func webKitServiceListIsPinned() {
        #expect(defaultResponsibleProcessChecks.map(\.description) == [
            "apple:com.apple.WebKit.Networking",
            "apple:com.apple.WebKit.WebContent",
            "apple:com.apple.WebKit.GPU",
            "apple:com.apple.WebKit.WebContent.CaptivePortal",
            "apple:com.apple.WebKit.WebContent.Development",
            "apple:com.apple.WebKit.WebContent.EnhancedSecurity",
        ])
    }
}
