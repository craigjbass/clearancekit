//
//  CELShadowStreamState.swift
//

import Foundation

@objc(CELShadowStreamState)
public final class CELShadowStreamState: NSObject, NSSecureCoding, @unchecked Sendable {
    public static var supportsSecureCoding: Bool { true }

    /// Oldest first.
    public let mismatches: [CELShadowMismatch]
    public let compileFailures: [CELShadowCompileFailure]

    public init(mismatches: [CELShadowMismatch], compileFailures: [CELShadowCompileFailure]) {
        self.mismatches = mismatches
        self.compileFailures = compileFailures
        super.init()
    }

    public required init?(coder: NSCoder) {
        guard
            let mismatches = coder.decodeArrayOfObjects(ofClass: CELShadowMismatch.self, forKey: "mismatches"),
            let compileFailures = coder.decodeArrayOfObjects(ofClass: CELShadowCompileFailure.self, forKey: "compileFailures")
        else { return nil }
        self.mismatches = mismatches
        self.compileFailures = compileFailures
        super.init()
    }

    public func encode(with coder: NSCoder) {
        coder.encode(mismatches as NSArray, forKey: "mismatches")
        coder.encode(compileFailures as NSArray, forKey: "compileFailures")
    }
}

public enum CELShadowXPCClasses {
    public static let streamState = NSSet(array: [
        CELShadowStreamState.self, CELShadowMismatch.self, CELShadowCompileFailure.self,
        NSArray.self, NSDate.self, NSUUID.self, NSString.self
    ]) as! Set<AnyHashable>

    public static let mismatch = NSSet(array: [
        CELShadowMismatch.self, NSDate.self, NSUUID.self, NSString.self
    ]) as! Set<AnyHashable>

    public static let compileFailures = NSSet(array: [
        CELShadowCompileFailure.self, NSArray.self, NSUUID.self, NSString.self
    ]) as! Set<AnyHashable>
}
