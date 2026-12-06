//
//  XPCPushReceivers.swift
//  clearancekit
//

import Foundation

@MainActor
struct XPCPushReceivers {
    let policyStore: PolicyStore
    let allowlistStore: AllowlistStore
    let quietListStore: QuietListStore
    let jailStore: JailStore
    let bundleUpdaterStore: BundleUpdaterStore
    let auditLogPrivacyStore: AuditLogPrivacyStore
    let auditLogAllowDecisionsStore: AuditLogAllowDecisionsStore
    let mcpQuietListToolsStore: MCPQuietListToolsStore
    let authorizationRequestWindow: AuthorizationRequestWindow
}
