//
//  ManagedAuditLogSensitiveFieldsLoader.swift
//  opfilter
//
//  Reads the managed AuditLogSensitiveFieldsPublic preference delivered via MDM
//  or a manually installed .mobileconfig profile.
//

import Foundation
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "managed-config")

struct ManagedAuditLogSensitiveFieldsLoader {
    private static let sensitiveFieldsPublicKey: CFString = "AuditLogSensitiveFieldsPublic" as CFString

    private let preferencesDomain: CFString

    init(preferencesDomain: String) {
        self.preferencesDomain = preferencesDomain as CFString
    }

    func load() -> ManagedAuditLogSensitiveFieldsPreference {
        let preference = parseManagedAuditLogSensitiveFieldsPublic(CFPreferencesCopyAppValue(Self.sensitiveFieldsPublicKey, preferencesDomain))
        logLoadedPreference(preference)
        return preference
    }

    func loadWithSync() -> ManagedAuditLogSensitiveFieldsPreference {
        CFPreferencesAppSynchronize(preferencesDomain)
        return load()
    }

    private func logLoadedPreference(_ preference: ManagedAuditLogSensitiveFieldsPreference) {
        switch preference {
        case .absent:
            logger.info("ManagedAuditLogSensitiveFieldsLoader: No managed AuditLogSensitiveFieldsPublic found — the user setting applies")
        case .sensitiveFields(.visible):
            logger.info("ManagedAuditLogSensitiveFieldsLoader: AuditLogSensitiveFieldsPublic is true — the audit log shows paths and user names")
        case .sensitiveFields(.redacted):
            logger.info("ManagedAuditLogSensitiveFieldsLoader: AuditLogSensitiveFieldsPublic is false — the audit log redacts paths and user names")
        case .malformed:
            logger.error("ManagedAuditLogSensitiveFieldsLoader: AuditLogSensitiveFieldsPublic is not a boolean — the audit log redacts paths and user names")
        }
    }
}
