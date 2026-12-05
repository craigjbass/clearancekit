//
//  ResolvedTeamID.swift
//  Shared
//

public enum PlatformBinaryStatus {
    case platformBinary
    case notPlatformBinary

    public init(isPlatformBinary: Bool) {
        self = isPlatformBinary ? .platformBinary : .notPlatformBinary
    }
}

private let noTeamID = ""

// Policy code uses `appleTeamID` as the only test for an Apple platform
// binary. A signature without a certificate can carry any team ID string, so a
// raw team ID equal to `appleTeamID` must never reach policy code
// (GHSA-hj6h-3w6v-cgw3).
public func resolvedTeamID(rawTeamID: String, platformStatus: PlatformBinaryStatus) -> String {
    switch platformStatus {
    case .platformBinary:
        return appleTeamID
    case .notPlatformBinary:
        return rawTeamID == appleTeamID ? noTeamID : rawTeamID
    }
}
