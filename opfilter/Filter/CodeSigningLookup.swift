//
//  CodeSigningLookup.swift
//  opfilter
//

import Foundation
import Security

func secCode(forPID pid: pid_t) -> SecCode? {
    let attrs = [kSecGuestAttributePid: NSNumber(value: pid)] as CFDictionary
    var code: SecCode?
    guard SecCodeCopyGuestWithAttributes(nil, attrs, SecCSFlags(rawValue: 0), &code) == errSecSuccess else { return nil }
    return code
}

func codeSigningInfo(for code: SecCode) -> (teamID: String, signingID: String) {
    var staticCode: SecStaticCode?
    guard SecCodeCopyStaticCode(code, SecCSFlags(rawValue: 0), &staticCode) == errSecSuccess,
          let staticCode else { return ("", "") }
    var dict: CFDictionary?
    // kSecCSSigningInformation = 2: request team ID, signing identifier, etc.
    guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: 2), &dict) == errSecSuccess,
          let info = dict as? [CFString: Any] else { return ("", "") }
    let signingID = info[kSecCodeInfoIdentifier] as? String ?? ""
    let rawTeamID = info[kSecCodeInfoTeamIdentifier] as? String ?? ""
    let teamID = resolvedTeamID(rawTeamID: rawTeamID, platformStatus: PlatformBinaryStatus(isPlatformBinary: isApplePlatformBinary(staticCode)))
    return (teamID, signingID)
}

private func isApplePlatformBinary(_ staticCode: SecStaticCode) -> Bool {
    var requirement: SecRequirement?
    guard SecRequirementCreateWithString("anchor apple" as CFString, SecCSFlags(rawValue: 0), &requirement) == errSecSuccess,
          let requirement else { return false }
    return SecStaticCodeCheckValidity(staticCode, SecCSFlags(rawValue: 0), requirement) == errSecSuccess
}
