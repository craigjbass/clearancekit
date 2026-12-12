import Foundation
import Testing

@Suite("Preset catalog build phase")
struct PresetCatalogBuildPhaseTests {
    private static let repositoryRoot = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
    private static let projectFile = repositoryRoot.appendingPathComponent("clearancekit.xcodeproj/project.xcproj")
    private static let presetFolderName = "Presets"
    private static let phaseName = "Generate Preset Catalog"
    private static let generatingTargets = ["clearancekit", "opfilter", "clearancekitTests"]
    private static let toolTarget = "clearancekit-cli"
    private static let toolInputPath = "$(BUILT_PRODUCTS_DIR)/clearancekit-cli"
    private static let outputPath = "$(DERIVED_FILE_DIR)/PresetCatalog.generated.swift"
    private static let generateCommand = #""${BUILT_PRODUCTS_DIR}/clearancekit-cli" generate-presets --presets "${SRCROOT}/Presets" --previous "${SRCROOT}/Presets/previous/translated-v1.json" --previous "${SRCROOT}/Presets/previous/catalog-v1.json" --output "${DERIVED_FILE_DIR}/PresetCatalog.generated.swift""#

    private struct Project: Decodable {
        let targets: [Target]
    }

    private struct Target: Decodable {
        let name: String
        let dependencies: [String]?
        let buildPhases: [BuildPhase]

        enum CodingKeys: String, CodingKey {
            case name
            case dependencies
            case buildPhases = "build-phases"
        }
    }

    private enum BuildPhase: Decodable {
        case standard
        case script(ScriptPhase)

        init(from decoder: Decoder) throws {
            let container = try decoder.singleValueContainer()
            if (try? container.decode(String.self)) != nil {
                self = .standard
                return
            }
            self = .script(try container.decode(ScriptPhase.self))
        }
    }

    private struct ScriptPhase: Decodable {
        let name: String
        let inputPaths: [String]?
        let outputPaths: [String]?
        let script: [String]?

        enum CodingKeys: String, CodingKey {
            case name
            case inputPaths = "input-paths"
            case outputPaths = "output-paths"
            case script
        }
    }

    private static func loadProject() throws -> Project {
        let decoder = JSONDecoder()
        decoder.allowsJSON5 = true
        return try decoder.decode(Project.self, from: Data(contentsOf: projectFile))
    }

    private static func presetPhase(of target: Target) -> ScriptPhase? {
        for phase in target.buildPhases {
            guard case .script(let script) = phase, script.name == phaseName else { continue }
            return script
        }
        return nil
    }

    private static func expectedInputPaths() throws -> Set<String> {
        let folder = repositoryRoot.appendingPathComponent(presetFolderName)
        guard let enumerator = FileManager.default.enumerator(at: folder, includingPropertiesForKeys: nil) else {
            Issue.record("cannot list \(folder.path)")
            return []
        }
        let rootPrefix = "\(repositoryRoot.standardizedFileURL.path)/"
        let jsonPaths = enumerator.compactMap { $0 as? URL }
            .filter { $0.pathExtension == "json" }
            .map { "$(SRCROOT)/\($0.standardizedFileURL.path.dropFirst(rootPrefix.count))" }
        return Set(jsonPaths + [toolInputPath, "$(SRCROOT)/\(presetFolderName)"])
    }

    @Test("each generating target runs the phase over every preset file and depends on the tool")
    func eachGeneratingTargetListsEveryPresetFile() throws {
        let project = try Self.loadProject()
        let expected = try Self.expectedInputPaths()

        for targetName in Self.generatingTargets {
            let target = try #require(project.targets.first { $0.name == targetName }, "\(targetName)")
            let phase = try #require(Self.presetPhase(of: target), "\(targetName)")

            #expect(Set(phase.inputPaths ?? []) == expected, "\(targetName)")
            #expect(phase.outputPaths == [Self.outputPath], "\(targetName)")
            #expect(target.dependencies?.contains(Self.toolTarget) == true, "\(targetName)")
        }
    }

    @Test("each generating target passes translated-v1, then catalog-v1, as previous files")
    func eachGeneratingTargetPassesBothPreviousFiles() throws {
        let project = try Self.loadProject()

        for targetName in Self.generatingTargets {
            let target = try #require(project.targets.first { $0.name == targetName }, "\(targetName)")
            let phase = try #require(Self.presetPhase(of: target), "\(targetName)")

            #expect(phase.script?.contains(Self.generateCommand) == true, "\(targetName)")
        }
    }
}
