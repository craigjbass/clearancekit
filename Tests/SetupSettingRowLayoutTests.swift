//
//  SetupSettingRowLayoutTests.swift
//  clearancekitTests
//
//  The Setup view is a VStack in a window with a 480 pt minimum height.
//  The minimum height of each setting row adds to the window minimum. A row
//  that wraps its description to a very large height at its minimum width
//  makes AppKit unable to size the window, and the window draws no content.
//

import Testing
import SwiftUI
import AppKit

@Suite("Setup setting row layout")
@MainActor
struct SetupSettingRowLayoutTests {
    private let maximumRowMinimumHeight: CGFloat = 160
    private let unboundedHeight = CGSize(width: 0, height: 100_000)

    @Test("the audit log privacy row keeps a small minimum height after opfilter pushes the setting")
    func privacyRowMinimumHeight() {
        let store = AuditLogPrivacyStore(service: FakeAuditLogPrivacyService(), authenticate: { _ in })
        store.receivedSetting(AuditLogPrivacySetting(managedSensitiveFields: nil, userSensitiveFields: .redacted))

        let minimum = NSHostingController(rootView: AuditLogPrivacyRow(store: store)).sizeThatFits(in: unboundedHeight)

        #expect(minimum.height <= maximumRowMinimumHeight)
    }

    @Test("the audit log allow decisions row keeps a small minimum height after opfilter pushes the setting")
    func allowDecisionsRowMinimumHeight() {
        let store = AuditLogAllowDecisionsStore(service: FakeAuditLogAllowDecisionsService(), authenticate: { _ in })
        store.receivedSetting(AuditLogAllowDecisionsSetting(managedAllowDecisions: nil, userAllowDecisions: .omitted))

        let minimum = NSHostingController(rootView: AuditLogAllowDecisionsRow(store: store)).sizeThatFits(in: unboundedHeight)

        #expect(minimum.height <= maximumRowMinimumHeight)
    }

    @Test("the MCP quiet list tools row keeps a small minimum height after opfilter pushes the setting")
    func mcpQuietListToolsRowMinimumHeight() {
        let store = MCPQuietListToolsStore(service: FakeMCPQuietListToolsService(), authenticate: { _ in })
        store.receivedAccess(.disabled)

        let minimum = NSHostingController(rootView: MCPQuietListToolsRow(store: store)).sizeThatFits(in: unboundedHeight)

        #expect(minimum.height <= maximumRowMinimumHeight)
    }
}

@MainActor
private final class FakeAuditLogPrivacyService: AuditLogPrivacyServiceProtocol {
    func setAuditLogSensitiveFields(_ sensitiveFields: AuditLogSensitiveFields) async throws {}
}

@MainActor
private final class FakeAuditLogAllowDecisionsService: AuditLogAllowDecisionsServiceProtocol {
    func setAuditLogAllowDecisions(_ allowDecisions: AuditLogAllowDecisions) async throws {}
}

@MainActor
private final class FakeMCPQuietListToolsService: MCPQuietListToolsServiceProtocol {
    func setMCPQuietListToolsAccess(_ access: MCPQuietListToolsAccess) async throws {}
}
