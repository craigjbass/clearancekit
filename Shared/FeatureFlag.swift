//
//  FeatureFlag.swift
//

import Foundation

struct FeatureFlag: Codable, Equatable {
    let id: UUID
    let name: String
    let enabled: Bool
}

enum FeatureFlagID {
    static let mcpServerEnabled = UUID(uuidString: "F1A90000-0001-0001-0001-000000000001")!
    static let bundleProtectionEnabled = UUID(uuidString: "F7E505BC-C1F8-480E-8679-B5E4B6EA52B4")!
    static let advancedModeEnabled = UUID(uuidString: "5E50BF67-494F-4A8F-AF3F-46F9626EA323")!
    static let celShadowModeEnabled = UUID(uuidString: "73E31711-416F-469C-A01E-C0A663179AD6")!
    static let auditLogSensitiveFieldsPublic = UUID(uuidString: "417324FD-D663-4CCF-82C6-73D87B23D64A")!
    static let auditLogAllowDecisionsLogged = UUID(uuidString: "B33E6DF1-3E8F-42FE-9798-E014DF86F3E5")!
    static let mcpQuietListToolsEnabled = UUID(uuidString: "59A860DC-1B9F-489F-B2B9-FB438CC7EAE8")!
    static let celEngineDecides = UUID(uuidString: "7E6F0FF7-2B6C-456D-884C-B791C37B8B7A")!
}
