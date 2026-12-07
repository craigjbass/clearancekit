//
//  ManagedCELEngineDecidesLoader.swift
//  opfilter
//
//  Reads the managed CELEngineDecides preference delivered via MDM or a
//  manually installed .mobileconfig profile.
//
//  Plist / mobileconfig schema:
//
//    CELEngineDecides (boolean, optional) — true locks the CEL engine on, so
//                                           the user cannot turn it off; false
//                                           and any other type are ignored
//

import Foundation
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "managed-config")

enum ManagedCELEngineDecidesLoader {
    private static let preferencesDomain: CFString = XPCConstants.managedPreferencesDomain as CFString
    private static let celEngineDecidesKey: CFString = "CELEngineDecides" as CFString

    static func load() -> ManagedCELEngineDecidesPreference {
        let preference = parseManagedCELEngineDecides(CFPreferencesCopyAppValue(celEngineDecidesKey, preferencesDomain))
        logLoadedPreference(preference)
        return preference
    }

    static func loadWithSync() -> ManagedCELEngineDecidesPreference {
        CFPreferencesAppSynchronize(preferencesDomain)
        return load()
    }

    private static func logLoadedPreference(_ preference: ManagedCELEngineDecidesPreference) {
        switch preference {
        case .absent:
            logger.info("ManagedCELEngineDecidesLoader: No managed CELEngineDecides found — the user setting applies")
        case .lockedOn:
            logger.info("ManagedCELEngineDecidesLoader: CELEngineDecides is true — the CEL engine decides and the user cannot turn it off")
        case .falseIgnored:
            logger.warning("ManagedCELEngineDecidesLoader: CELEngineDecides is false — a profile can only lock the CEL engine on, so the user setting applies")
        case .malformed:
            logger.error("ManagedCELEngineDecidesLoader: CELEngineDecides is not a boolean — the user setting applies")
        }
    }
}
