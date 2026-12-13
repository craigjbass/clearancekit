import Foundation

// Only the Safari and Mail presets keep the branch that allows a WebKit
// service for a listed responsible process.
enum PresetWebKitBranchRules {
    static let ruleIDs: Set<UUID> = [
        UUID(uuidString: "A1B2C3D4-0001-0001-0001-000000000001")!,
        UUID(uuidString: "A1B2C3D4-0001-0001-0001-000000000002")!,
        UUID(uuidString: "A1B2C3D4-0001-0001-0001-000000000003")!,
        UUID(uuidString: "B0267342-C6B1-4348-8412-C188DF765752")!,
        UUID(uuidString: "A1B2C3D4-0003-0001-0001-000000000001")!,
        UUID(uuidString: "A1B2C3D4-0003-0001-0001-000000000002")!,
        UUID(uuidString: "A1B2C3D4-0003-0001-0001-000000000003")!,
    ]
}
