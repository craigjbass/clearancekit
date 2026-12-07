//
//  CELRuleTemplate.swift
//  clearancekit
//

import Foundation

enum CELRuleTemplate {
    static func newRuleJSON(id: UUID) -> String {
        """
        {
          "id": "\(id.uuidString)",
          "title": "New rule",
          "description": "",
          "mitre": [],
          "applies": {
            "path": "/Users/*/Documents/Protected",
            "when": "access == WRITE"
          },
          "evaluate": "process.signature in ['apple:com.apple.finder'] ? ALLOW : DENY",
          "authorizationSessionSeconds": 300
        }
        """
    }
}
