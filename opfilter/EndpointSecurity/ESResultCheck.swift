//
//  ESResultCheck.swift
//  opfilter
//
//  Logs the result of each ES response and cache clear that fails, and each
//  change of the file-access cache clears between failing and succeeding.
//

import EndpointSecurity
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "es-result")

enum ESClientName: String {
    case fileAccess = "file-access"
    case jail
    case tamperResistance = "tamper-resistance"
}

// ES does not take a failed response. The operation then waits until the
// message deadline, and ES applies its default action.
func checkResponse(_ result: es_respond_result_t, client: ESClientName) {
    guard result != ES_RESPOND_RESULT_SUCCESS else { return }
    logger.fault("ES \(client.rawValue, privacy: .public) client: response failed with result \(result.rawValue, privacy: .public)")
}

// A failed clear keeps cached decisions that the change made out of date.
func checkCacheClear(_ result: es_clear_cache_result_t, client: ESClientName) {
    guard result != ES_CLEAR_CACHE_RESULT_SUCCESS else { return }
    logger.fault("ES \(client.rawValue, privacy: .public) client: cache clear failed with result \(result.rawValue, privacy: .public)")
}

func logCacheClearHealthChange(_ change: CacheClearHealthChange, client: ESClientName) {
    switch change {
    case .startedFailing(let result):
        logger.fault("ES \(client.rawValue, privacy: .public) client: cache clear failed with result \(result.rawValue, privacy: .public); cached allows are off and opfilter retries the clear")
    case .recovered:
        logger.notice("ES \(client.rawValue, privacy: .public) client: cache clear succeeded again; cached allows are on")
    }
}
