//
//  CELShadowMismatch.swift
//

import Foundation

@objc(CELShadowMismatch)
public final class CELShadowMismatch: NSObject, NSSecureCoding, @unchecked Sendable {
    public static var supportsSecureCoding: Bool { true }

    public static let maximumSourceLength = 4_096
    public static let sourceTruncationMarker = " … [truncated]"

    public static func truncatedSource(_ source: String) -> String {
        guard source.unicodeScalars.count > maximumSourceLength else { return source }
        var truncated = String.UnicodeScalarView(source.unicodeScalars.prefix(maximumSourceLength))
        truncated.append(contentsOf: sourceTruncationMarker.unicodeScalars)
        return String(truncated)
    }

    public let timestamp: Date
    public let correlationID: UUID
    public let ruleID: UUID
    public let rulePathPattern: String
    public let ruleSource: String
    public let currentDecisionKind: CELShadowDecisionKind
    public let celDecisionKind: CELShadowDecisionKind
    public let celError: String?
    public let operation: String
    public let accessKind: String
    public let path: String
    public let secondaryPath: String?
    public let processPath: String
    public let processSignature: String
    public let responsibleProcessPath: String
    public let responsibleProcessSignature: String
    public let celAppliesSource: String?
    public let celEvaluationSource: String?

    public init(
        timestamp: Date,
        correlationID: UUID,
        ruleID: UUID,
        rulePathPattern: String,
        ruleSource: String,
        currentDecisionKind: CELShadowDecisionKind,
        celDecisionKind: CELShadowDecisionKind,
        celError: String?,
        operation: String,
        accessKind: String,
        path: String,
        secondaryPath: String?,
        processPath: String,
        processSignature: String,
        responsibleProcessPath: String,
        responsibleProcessSignature: String,
        celAppliesSource: String?,
        celEvaluationSource: String?
    ) {
        self.timestamp = timestamp
        self.correlationID = correlationID
        self.ruleID = ruleID
        self.rulePathPattern = rulePathPattern
        self.ruleSource = ruleSource
        self.currentDecisionKind = currentDecisionKind
        self.celDecisionKind = celDecisionKind
        self.celError = celError
        self.operation = operation
        self.accessKind = accessKind
        self.path = path
        self.secondaryPath = secondaryPath
        self.processPath = processPath
        self.processSignature = processSignature
        self.responsibleProcessPath = responsibleProcessPath
        self.responsibleProcessSignature = responsibleProcessSignature
        self.celAppliesSource = celAppliesSource
        self.celEvaluationSource = celEvaluationSource
        super.init()
    }

    public required init?(coder: NSCoder) {
        func string(_ key: String) -> String? {
            coder.decodeObject(of: NSString.self, forKey: key) as String?
        }
        guard
            let timestamp = coder.decodeObject(of: NSDate.self, forKey: "timestamp") as Date?,
            let correlationID = coder.decodeObject(of: NSUUID.self, forKey: "correlationID") as UUID?,
            let ruleID = coder.decodeObject(of: NSUUID.self, forKey: "ruleID") as UUID?,
            let rulePathPattern = string("rulePathPattern"),
            let ruleSource = string("ruleSource"),
            let currentDecisionKind = string("currentDecisionKind").flatMap(CELShadowDecisionKind.init(rawValue:)),
            let celDecisionKind = string("celDecisionKind").flatMap(CELShadowDecisionKind.init(rawValue:)),
            let operation = string("operation"),
            let accessKind = string("accessKind"),
            let path = string("path"),
            let processPath = string("processPath"),
            let processSignature = string("processSignature"),
            let responsibleProcessPath = string("responsibleProcessPath"),
            let responsibleProcessSignature = string("responsibleProcessSignature")
        else { return nil }
        self.timestamp = timestamp
        self.correlationID = correlationID
        self.ruleID = ruleID
        self.rulePathPattern = rulePathPattern
        self.ruleSource = ruleSource
        self.currentDecisionKind = currentDecisionKind
        self.celDecisionKind = celDecisionKind
        self.celError = string("celError")
        self.operation = operation
        self.accessKind = accessKind
        self.path = path
        self.secondaryPath = string("secondaryPath")
        self.processPath = processPath
        self.processSignature = processSignature
        self.responsibleProcessPath = responsibleProcessPath
        self.responsibleProcessSignature = responsibleProcessSignature
        self.celAppliesSource = string("celAppliesSource")
        self.celEvaluationSource = string("celEvaluationSource")
        super.init()
    }

    public func encode(with coder: NSCoder) {
        coder.encode(timestamp as NSDate, forKey: "timestamp")
        coder.encode(correlationID as NSUUID, forKey: "correlationID")
        coder.encode(ruleID as NSUUID, forKey: "ruleID")
        coder.encode(rulePathPattern as NSString, forKey: "rulePathPattern")
        coder.encode(ruleSource as NSString, forKey: "ruleSource")
        coder.encode(currentDecisionKind.rawValue as NSString, forKey: "currentDecisionKind")
        coder.encode(celDecisionKind.rawValue as NSString, forKey: "celDecisionKind")
        coder.encode(celError as NSString?, forKey: "celError")
        coder.encode(operation as NSString, forKey: "operation")
        coder.encode(accessKind as NSString, forKey: "accessKind")
        coder.encode(path as NSString, forKey: "path")
        coder.encode(secondaryPath as NSString?, forKey: "secondaryPath")
        coder.encode(processPath as NSString, forKey: "processPath")
        coder.encode(processSignature as NSString, forKey: "processSignature")
        coder.encode(responsibleProcessPath as NSString, forKey: "responsibleProcessPath")
        coder.encode(responsibleProcessSignature as NSString, forKey: "responsibleProcessSignature")
        coder.encode(celAppliesSource as NSString?, forKey: "celAppliesSource")
        coder.encode(celEvaluationSource as NSString?, forKey: "celEvaluationSource")
    }
}
