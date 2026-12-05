//
//  ManagedAuditLogAllowDecisionsLoader.swift
//  opfilter
//
//  Reads the managed AuditLogAllowDecisions preference delivered via MDM
//  or a manually installed .mobileconfig profile.
//

import Foundation
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "managed-config")

struct ManagedAuditLogAllowDecisionsLoader {
    private static let allowDecisionsKey: CFString = "AuditLogAllowDecisions" as CFString

    private let preferencesDomain: CFString

    init(preferencesDomain: String) {
        self.preferencesDomain = preferencesDomain as CFString
    }

    func load() -> ManagedAuditLogAllowDecisionsPreference {
        let preference = parseManagedAuditLogAllowDecisions(CFPreferencesCopyAppValue(Self.allowDecisionsKey, preferencesDomain))
        logLoadedPreference(preference)
        return preference
    }

    func loadWithSync() -> ManagedAuditLogAllowDecisionsPreference {
        CFPreferencesAppSynchronize(preferencesDomain)
        return load()
    }

    private func logLoadedPreference(_ preference: ManagedAuditLogAllowDecisionsPreference) {
        switch preference {
        case .absent:
            logger.info("ManagedAuditLogAllowDecisionsLoader: No managed AuditLogAllowDecisions found — the user setting applies")
        case .allowDecisions(.logged):
            logger.info("ManagedAuditLogAllowDecisionsLoader: AuditLogAllowDecisions is true — the audit log writes allowed and denied accesses")
        case .allowDecisions(.omitted):
            logger.info("ManagedAuditLogAllowDecisionsLoader: AuditLogAllowDecisions is false — the audit log writes denied accesses only")
        case .malformed:
            logger.error("ManagedAuditLogAllowDecisionsLoader: AuditLogAllowDecisions is not a boolean — the audit log writes denied accesses only")
        }
    }
}
