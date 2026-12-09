enum MITRETechniqueStatus: Equatable {
    case active
    case deprecated
    case revoked
}

struct MITRETechnique: Equatable {
    let identifier: String
    let name: String
    let status: MITRETechniqueStatus
}

enum MITRETechniqueCatalog {
    static let attackVersion: String = MITRETechniqueCatalogData.attackVersion

    private static let techniquesByIdentifier: [String: MITRETechnique] = Dictionary(
        uniqueKeysWithValues: MITRETechniqueCatalogData.techniques.map { ($0.identifier, $0) }
    )

    static func technique(for id: MITRETechniqueID) -> MITRETechnique? {
        techniquesByIdentifier[id.identifier]
    }
}

enum MITRETechniqueWarning: Equatable {
    case unknown
    case deprecated
    case revoked
}

struct MITRETechniqueLine: Equatable {
    let identifier: String
    let name: String?
    let warning: MITRETechniqueWarning?

    static func lines(for ids: [MITRETechniqueID]) -> [MITRETechniqueLine] {
        ids.map(line(for:))
    }

    static func label(for id: MITRETechniqueID) -> String {
        guard let technique = MITRETechniqueCatalog.technique(for: id) else { return id.identifier }
        return "\(technique.identifier) \(technique.name)"
    }

    private static func line(for id: MITRETechniqueID) -> MITRETechniqueLine {
        guard let technique = MITRETechniqueCatalog.technique(for: id) else {
            return MITRETechniqueLine(identifier: id.identifier, name: nil, warning: .unknown)
        }
        return MITRETechniqueLine(identifier: id.identifier, name: technique.name, warning: warning(for: technique.status))
    }

    private static func warning(for status: MITRETechniqueStatus) -> MITRETechniqueWarning? {
        switch status {
        case .active: return nil
        case .deprecated: return .deprecated
        case .revoked: return .revoked
        }
    }
}
