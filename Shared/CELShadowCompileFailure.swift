//
//  CELShadowCompileFailure.swift
//

import Foundation

@objc(CELShadowCompileFailure)
public final class CELShadowCompileFailure: NSObject, NSSecureCoding, @unchecked Sendable {
    public static var supportsSecureCoding: Bool { true }

    public let ruleID: UUID
    public let rulePath: String
    public let stage: String
    public let errorText: String

    public init(ruleID: UUID, rulePath: String, stage: CELShadowCompileStage, errorText: String) {
        self.ruleID = ruleID
        self.rulePath = rulePath
        self.stage = stage.rawValue
        self.errorText = errorText
        super.init()
    }

    public required init?(coder: NSCoder) {
        guard
            let ruleID = coder.decodeObject(of: NSUUID.self, forKey: "ruleID") as UUID?,
            let rulePath = coder.decodeObject(of: NSString.self, forKey: "rulePath") as String?,
            let stage = coder.decodeObject(of: NSString.self, forKey: "stage") as String?,
            let errorText = coder.decodeObject(of: NSString.self, forKey: "errorText") as String?
        else { return nil }
        self.ruleID = ruleID
        self.rulePath = rulePath
        self.stage = stage
        self.errorText = errorText
        super.init()
    }

    public func encode(with coder: NSCoder) {
        coder.encode(ruleID as NSUUID, forKey: "ruleID")
        coder.encode(rulePath as NSString, forKey: "rulePath")
        coder.encode(stage as NSString, forKey: "stage")
        coder.encode(errorText as NSString, forKey: "errorText")
    }
}
