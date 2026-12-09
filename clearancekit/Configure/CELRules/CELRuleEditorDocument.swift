//
//  CELRuleEditorDocument.swift
//  clearancekit
//

import Foundation

enum CELRuleEditorArea: Hashable {
    case metadata
    case appliesWhen
    case evaluate
}

struct CELRuleEditorDocument: Hashable {
    var metadataText: String
    var appliesWhenText: String
    var evaluateText: String

    private enum Key {
        static let evaluate = "evaluate"
        static let applies = "applies"
        static let when = "when"
    }

    static func split(_ definition: CELRuleDefinition) -> Result<CELRuleEditorDocument, CELRuleJSONError> {
        CELRuleJSONCodec.encodeMetadata(definition).map {
            CELRuleEditorDocument(
                metadataText: $0,
                appliesWhenText: definition.appliesCondition ?? "",
                evaluateText: definition.evaluation
            )
        }
    }

    func text(of area: CELRuleEditorArea) -> String {
        switch area {
        case .metadata: return metadataText
        case .appliesWhen: return appliesWhenText
        case .evaluate: return evaluateText
        }
    }

    mutating func replace(_ area: CELRuleEditorArea, with text: String) {
        switch area {
        case .metadata: metadataText = text
        case .appliesWhen: appliesWhenText = text
        case .evaluate: evaluateText = text
        }
    }

    func movingCELFieldsOutOfMetadata() -> CELRuleEditorDocument? {
        guard var metadata = parsedMetadataObject() else { return nil }
        var moved = self
        var movedAnyField = false

        if let evaluateValue = metadata.removeValue(forKey: Key.evaluate) {
            guard let evaluate = evaluateValue as? String else { return nil }
            moved.evaluateText = evaluate
            movedAnyField = true
        }
        if var applies = metadata[Key.applies] as? [String: Any], let whenValue = applies.removeValue(forKey: Key.when) {
            guard let appliesWhen = whenValue as? String else { return nil }
            moved.appliesWhenText = appliesWhen
            metadata[Key.applies] = applies
            movedAnyField = true
        } else if movedAnyField {
            moved.appliesWhenText = ""
        }
        guard movedAnyField else { return nil }

        guard let metadataText = moved.writtenMetadata(metadata) else { return nil }
        moved.metadataText = metadataText
        return moved
    }

    private func parsedMetadataObject() -> [String: Any]? {
        // nil is the designed outcome: metadata text that is not JSON offers no move to the CEL editors.
        guard let parsed = try? JSONSerialization.jsonObject(with: Data(metadataText.utf8)) else { return nil }
        return parsed as? [String: Any]
    }

    private func writtenMetadata(_ metadata: [String: Any]) -> String? {
        // nil is the designed outcome: metadata that cannot serialise gives no move to the CEL editors.
        guard let data = try? JSONSerialization.data(
            withJSONObject: metadata,
            options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        ) else { return nil }
        let reserialised = String(decoding: data, as: UTF8.self)
        let decoded = CELRuleJSONCodec.decodeCompiled(metadata: reserialised, appliesWhen: appliesWhenText, evaluate: evaluateText)
        guard case .success(let document) = decoded,
              case .success(let canonical) = CELRuleJSONCodec.encodeMetadata(document.definition) else {
            return reserialised
        }
        return canonical
    }
}
