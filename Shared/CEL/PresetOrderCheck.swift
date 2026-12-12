import Foundation

struct PresetOrderCheck {
    let listedIDs: [String]
    let findings: [PresetCatalogFinding]

    static func check(_ order: PresetSourceFile, presetIDs: [String]) -> PresetOrderCheck {
        switch PresetJSONText.parse(order.text) {
        case .failure(let fault):
            return refused(PresetCatalogFinding(path: order.path, line: fault.line, ruleID: nil, text: fault.text))
        case .success(let parsed):
            guard let listedIDs = parsed as? [String] else {
                return refused(finding(order, text: "the order list must be a JSON list of preset IDs."))
            }
            return check(order, listedIDs: listedIDs, presetIDs: presetIDs)
        }
    }

    private static func check(_ order: PresetSourceFile, listedIDs: [String], presetIDs: [String]) -> PresetOrderCheck {
        let knownIDs = Set(presetIDs)
        var seenIDs: Set<String> = []
        var findings: [PresetCatalogFinding] = []
        for listedID in listedIDs {
            guard seenIDs.insert(listedID).inserted else {
                findings.append(finding(order, text: "preset \"\(listedID)\" is listed more than once."))
                continue
            }
            if !knownIDs.contains(listedID) {
                findings.append(finding(order, text: "preset \"\(listedID)\" has no preset file."))
            }
        }
        for presetID in presetIDs where !seenIDs.contains(presetID) {
            findings.append(finding(order, text: "preset \"\(presetID)\" is not listed."))
        }
        return PresetOrderCheck(listedIDs: listedIDs, findings: findings)
    }

    private static func refused(_ finding: PresetCatalogFinding) -> PresetOrderCheck {
        PresetOrderCheck(listedIDs: [], findings: [finding])
    }

    private static func finding(_ order: PresetSourceFile, text: String) -> PresetCatalogFinding {
        PresetCatalogFinding(path: order.path, line: PresetJSONText.firstLine, ruleID: nil, text: text)
    }
}
