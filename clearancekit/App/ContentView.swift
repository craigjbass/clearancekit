//
//  ContentView.swift
//  clearancekit
//
//  Created by Craig J. Bass on 26/01/2026.
//

import SwiftUI
import AppKit

enum SidebarItem: String, CaseIterable, Identifiable {
    case events       = "Events"
    case tamperEvents = "Tamper Events"
    case policy      = "Policy"
    case presets     = "App Protections"
    case jail        = "Jail"
    case allowlist        = "Allowlist"
    case bundleUpdaters   = "Bundle Updaters"
    case processes   = "Processes"
    case processTree = "Process Tree"
    case metrics     = "Metrics"
    case celShadow   = "CEL Differences"
    case setup       = "Setup"
    case mcpAgents   = "MCP Agents"
    case exportSanta         = "Santa"
    case exportClearanceKit  = "ClearanceKit (.mobileconfig)"

    var id: String { rawValue }

    var icon: String {
        switch self {
        case .events:       return "list.bullet"
        case .tamperEvents: return "exclamationmark.shield"
        case .policy:      return "shield"
        case .presets:     return "lock.app.dashed"
        case .jail:        return "lock.rectangle.on.rectangle"
        case .allowlist:      return "checkmark.shield"
        case .bundleUpdaters: return "arrow.down.app"
        case .processes:   return "cpu"
        case .processTree: return "list.bullet.indent"
        case .metrics:     return "chart.xyaxis.line"
        case .celShadow:   return "arrow.left.arrow.right"
        case .setup:              return "gearshape"
        case .mcpAgents:          return "person.badge.key"
        case .exportSanta:        return "square.and.arrow.up"
        case .exportClearanceKit: return "doc.richtext"
        }
    }
}

struct ContentView: View {
    @EnvironmentObject private var xpcClient: XPCClient
    @EnvironmentObject private var extensionManager: SystemExtensionManager
    @EnvironmentObject private var nav: NavigationState
    @EnvironmentObject private var protectionStore: AppProtectionStore
    @EnvironmentObject private var policyStore: PolicyStore
    @EnvironmentObject private var celRuleStore: CELRuleStore
    @State private var signatureIssue: PendingSignatureIssue? = nil
    @StateObject private var settingGate = WriteInProgressGate()
    @State private var settingError: Error? = nil

    private static let basicItems: Set<SidebarItem> = [.events, .presets, .setup]

    private var advancedMode: Bool { xpcClient.advancedModeEnabled }

    private var advancedModeBinding: Binding<Bool> {
        Binding(
            get: { xpcClient.advancedModeEnabled },
            set: { changeAdvancedMode(to: $0) }
        )
    }

    private var doubleStarCompatibilityRuleCount: Int {
        policyStore.doubleStarCompatibilityRuleCount(builtInPresetRules: builtInPresets.flatMap(\.rules))
    }

    var body: some View {
        VStack(spacing: 0) {
            if xpcClient.hasServiceVersionMismatch {
                ServiceVersionMismatchBanner {
                    nav.selection = .setup
                }
            }
            if doubleStarCompatibilityRuleCount > 0 {
                DoubleStarCompatibilityBanner(ruleCount: doubleStarCompatibilityRuleCount) {
                    changeAdvancedMode(to: true)
                    nav.selection = .policy
                }
            }
            NavigationSplitView {
                VStack(spacing: 0) {
                    advancedModeToggle
                    Divider()
                    List(selection: $nav.selection) {
                        Section("Monitor") {
                            Label(SidebarItem.events.rawValue, systemImage: SidebarItem.events.icon)
                                .tag(SidebarItem.events)
                            if advancedMode {
                                Label(SidebarItem.tamperEvents.rawValue, systemImage: SidebarItem.tamperEvents.icon)
                                    .tag(SidebarItem.tamperEvents)
                                Label(SidebarItem.processes.rawValue, systemImage: SidebarItem.processes.icon)
                                    .tag(SidebarItem.processes)
                                Label(SidebarItem.processTree.rawValue, systemImage: SidebarItem.processTree.icon)
                                    .tag(SidebarItem.processTree)
                                Label(SidebarItem.metrics.rawValue, systemImage: SidebarItem.metrics.icon)
                                    .tag(SidebarItem.metrics)
                                if xpcClient.celShadowModeEnabled {
                                    Label(SidebarItem.celShadow.rawValue, systemImage: SidebarItem.celShadow.icon)
                                        .tag(SidebarItem.celShadow)
                                }
                            }
                        }
                        Section("Configure") {
                            if advancedMode {
                                Label(SidebarItem.policy.rawValue, systemImage: SidebarItem.policy.icon)
                                    .tag(SidebarItem.policy)
                            }
                            Label(SidebarItem.presets.rawValue, systemImage: SidebarItem.presets.icon)
                                .tag(SidebarItem.presets)
                            if advancedMode {
                                Label(SidebarItem.jail.rawValue, systemImage: SidebarItem.jail.icon)
                                    .tag(SidebarItem.jail)
                                Label(SidebarItem.allowlist.rawValue, systemImage: SidebarItem.allowlist.icon)
                                    .tag(SidebarItem.allowlist)
                                Label(SidebarItem.bundleUpdaters.rawValue, systemImage: SidebarItem.bundleUpdaters.icon)
                                    .tag(SidebarItem.bundleUpdaters)
                            }
                            Label(SidebarItem.setup.rawValue, systemImage: SidebarItem.setup.icon)
                                .tag(SidebarItem.setup)
                            if advancedMode {
                                Label(SidebarItem.mcpAgents.rawValue, systemImage: SidebarItem.mcpAgents.icon)
                                    .tag(SidebarItem.mcpAgents)
                            }
                        }
                        if advancedMode {
                            Section("Export as\u{2026}") {
                                Label(SidebarItem.exportSanta.rawValue, systemImage: SidebarItem.exportSanta.icon)
                                    .tag(SidebarItem.exportSanta)
                                Label(SidebarItem.exportClearanceKit.rawValue, systemImage: SidebarItem.exportClearanceKit.icon)
                                    .tag(SidebarItem.exportClearanceKit)
                            }
                        }
                    }
                }
                .navigationSplitViewColumnWidth(min: 200, ideal: 220)
            } detail: {
                switch nav.selection {
                case .events:       EventsWindowView()
                case .tamperEvents: TamperEventsView()
                case .policy:      PolicyView()
                case .presets:     PresetsView()
                case .jail:        JailView()
                case .allowlist:       AllowlistView()
                case .bundleUpdaters:  BundleUpdaterAllowlistView()
                case .processes:   ProcessesView()
                case .processTree: ProcessTreeView()
                case .metrics:     MetricsView()
                case .celShadow:   CELShadowView()
                case .setup:       SetupView()
                case .mcpAgents:   MCPAgentsView()
                case .exportSanta:        SantaExportView()
                case .exportClearanceKit: ClearanceKitExportView()
                }
            }
        }
        .frame(minWidth: 720, minHeight: 480)
        .onAppear {
            ensureSelectionVisible()
        }
        .onChange(of: advancedMode) { _, _ in
            ensureSelectionVisible()
        }
        .onChange(of: xpcClient.celShadowModeEnabled) { _, enabled in
            guard !enabled, nav.selection == .celShadow else { return }
            nav.selection = .events
        }
        .onChange(of: xpcClient.pendingSignatureIssue) { _, issue in
            signatureIssue = issue
        }
        .sheet(item: $signatureIssue) { issue in
            DatabaseSignatureIssueView(issue: issue) { approved in
                if approved {
                    xpcClient.approveSignatureIssue()
                    return
                }
                xpcClient.rejectSignatureIssue()
            }
            .interactiveDismissDisabled()
        }
        // The binding setter is intentionally a no-op: interactive dismissal is disabled,
        // and the sheet is dismissed only by the Cancel/Finalize actions in DiscoverySessionRow,
        // which call AppProtectionStore.cancelDiscovery() or finalizeDiscovery(_:for:).
        .sheet(item: Binding(get: { protectionStore.activeDiscovery }, set: { _ in })) { session in
            DiscoverySessionRow(session: session)
                .padding()
                .frame(minWidth: 500)
                .interactiveDismissDisabled()
        }
        .writeFailureAlert($settingError)
    }

    private func changeAdvancedMode(to enabled: Bool) {
        Task {
            await settingGate.run {
                do {
                    try await xpcClient.setAdvancedModeEnabled(enabled)
                } catch {
                    settingError = error
                }
            }
        }
    }

    private func changeCELShadowMode(to enabled: Bool) {
        Task {
            await settingGate.run {
                do {
                    try await xpcClient.setCELShadowModeEnabled(enabled)
                } catch {
                    settingError = error
                }
            }
        }
    }

    private var celShadowModeBinding: Binding<Bool> {
        Binding(
            get: { xpcClient.celShadowModeEnabled },
            set: { changeCELShadowMode(to: $0) }
        )
    }

    private func changeCELEngineDecides(to enabled: Bool) {
        Task {
            await settingGate.run {
                do {
                    try await celRuleStore.setEngineMode(CELEngineMode(celEngineDecides: enabled))
                } catch {
                    if !BiometricAuth.isUserCancellation(error) { settingError = error }
                }
            }
        }
    }

    private var celEngineDecidesBinding: Binding<Bool> {
        Binding(
            get: { xpcClient.celEngineDecides },
            set: { changeCELEngineDecides(to: $0) }
        )
    }

    private var celEngineIsLockedByProfile: Bool {
        switch xpcClient.celEngineManagement {
        case .lockedOnByProfile: return true
        case .userSetting: return false
        }
    }

    private var celEngineToggleHelp: String {
        switch xpcClient.celEngineManagement {
        case .lockedOnByProfile:
            return "Your organization manages this setting and keeps the CEL rule engine on."
        case .userSetting:
            return "Decide file access with the CEL rule engine. CEL rules are enforced only while this is on. Turning it off needs Touch ID."
        }
    }

    @ViewBuilder
    private var celEngineToggles: some View {
        switch xpcClient.serviceBuildCompatibility {
        case .sameBuild:
            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Toggle(isOn: celShadowModeBinding) {
                        Text("Compare CEL engine")
                    }
                    .toggleStyle(.switch)
                    .controlSize(.small)
                    .disabled(settingGate.isWriting)
                    .help("Run the new CEL rule engine next to the current one and list every event where they decide differently. It never changes what ClearanceKit allows or denies.")
                    Spacer()
                }
                HStack {
                    Toggle(isOn: celEngineDecidesBinding) {
                        Text("CEL engine decides")
                    }
                    .toggleStyle(.switch)
                    .controlSize(.small)
                    .disabled(settingGate.isWriting || xpcClient.celRuleListAvailability != .received || celEngineIsLockedByProfile)
                    .help(celEngineToggleHelp)
                    Spacer()
                }
                if celEngineIsLockedByProfile {
                    Text("This setting is managed by your organization. The CEL engine always decides.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        case .unknown, .differentBuild:
            Text("CEL engine settings are available when the system extension is the same version as this app.")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    private var advancedModeToggle: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Toggle(isOn: advancedModeBinding) {
                    Text("Advanced")
                        .font(.headline)
                }
                .toggleStyle(.switch)
                .controlSize(.large)
                .disabled(settingGate.isWriting)
                Spacer()
            }
            if advancedMode {
                celEngineToggles
            }
        }
        .padding(.horizontal, 12)
        .padding(.top, 10)
        .padding(.bottom, 8)
    }

    private func ensureSelectionVisible() {
        guard !advancedMode, !Self.basicItems.contains(nav.selection) else { return }
        nav.selection = .events
    }
}

// MARK: - ServiceVersionMismatchBanner

private struct ServiceVersionMismatchBanner: View {
    let onSetup: () -> Void

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(.yellow)
            Text("Service version mismatch — reactivate the system extension to restore functionality.")
            Spacer()
            Button("Go to Setup", action: onSetup)
                .buttonStyle(.borderedProminent)
        }
        .padding(.horizontal)
        .padding(.vertical, 8)
        .background(Color(NSColor.windowBackgroundColor))
        Divider()
    }
}

// MARK: - DoubleStarCompatibilityBanner

private struct DoubleStarCompatibilityBanner: View {
    let ruleCount: Int
    let onShowRules: () -> Void

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
            Text(LocalizedStringKey(DoubleStarCompatibilityCopy.bannerTitle(ruleCount: ruleCount)))
            Spacer()
            Button("Show Rules", action: onShowRules)
        }
        .padding(.horizontal)
        .padding(.vertical, 8)
        .background(Color(NSColor.windowBackgroundColor))
        Divider()
    }
}

// MARK: - ExtensionAction

private enum ExtensionAction: String, Identifiable {
    case deactivate, update
    var id: String { rawValue }
}

// MARK: - SetupView

struct SetupView: View {
    @EnvironmentObject private var auditLogPrivacyStore: AuditLogPrivacyStore
    @EnvironmentObject private var auditLogAllowDecisionsStore: AuditLogAllowDecisionsStore
    @EnvironmentObject private var mcpQuietListToolsStore: MCPQuietListToolsStore
    @EnvironmentObject private var xpcClient: XPCClient
    @EnvironmentObject private var extensionManager: SystemExtensionManager
    @EnvironmentObject private var jailStore: JailStore
    @State private var pendingExtensionAction: ExtensionAction?
    @State private var activeJailedProcesses: ProcessListState = .loading

    var body: some View {
        VStack(spacing: 0) {
            setupStepsHeader
            Divider()
            extensionStatusRow
            Divider()
            fullDiskAccessRow
            Divider()
            connectionStatusRow
            Divider()
            AuditLogPrivacyRow(store: auditLogPrivacyStore)
            Divider()
            AuditLogAllowDecisionsRow(store: auditLogAllowDecisionsStore)
            Divider()
            MCPQuietListToolsRow(store: mcpQuietListToolsStore)
            Spacer()
            Divider()
            versionRow
        }
        .navigationTitle("Setup")
        .sheet(item: $pendingExtensionAction) { action in
            JailBreakWarningView(
                action: action,
                activeJailedProcesses: activeJailedProcesses,
                onProceed: {
                    executeExtensionAction(action)
                    pendingExtensionAction = nil
                },
                onCancel: { pendingExtensionAction = nil }
            )
        }
    }

    private var appBuildVersion: String { BuildInfo.gitHash.trimmingCharacters(in: CharacterSet(charactersIn: "+")) }

    private var setupStepsHeader: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("To get started, complete the following steps in order:")
                .font(.callout)
                .foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 3) {
                Text("1. Activate the system extension")
                Text("2. Grant Full Disk Access to 'ClearanceKit Endpoint Security Extension'")
            }
            .font(.callout)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding()
    }

    private var fullDiskAccessRow: some View {
        HStack {
            Text("Full Disk Access:")
                .font(.headline)
            Text("Required for ClearanceKit to monitor file access")
                .foregroundStyle(.secondary)
            Spacer()
            Button("Open Privacy & Security") {
                NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")!)
            }
        }
        .padding()
    }

    private var serviceIsOutOfDate: Bool {
        !xpcClient.serviceVersion.isEmpty && cleanHash(xpcClient.serviceVersion) != appBuildVersion
    }

    private func cleanHash(_ hash: String) -> String {
        hash.trimmingCharacters(in: CharacterSet(charactersIn: "+"))
    }

    private var extensionIsActiveFromConnection: Bool {
        extensionManager.extensionStatus == .unknown && xpcClient.isConnected
    }

    private var displayedExtensionStatus: SystemExtensionManager.ExtensionStatus {
        extensionIsActiveFromConnection ? .activated : extensionManager.extensionStatus
    }

    private var displayedExtensionMessage: String {
        extensionIsActiveFromConnection ? "Extension activated" : extensionManager.statusMessage
    }

    private var extensionStatusRow: some View {
        HStack {
            Text("Extension:")
                .font(.headline)
            Text(displayedExtensionMessage)
                .foregroundColor(.secondary)
            if serviceIsOutOfDate {
                Text("v\(xpcClient.serviceVersion)")
                    .foregroundStyle(.orange)
                    .font(.caption)
            }
            Spacer()
            if displayedExtensionStatus != .activated {
                Button("Activate") { extensionManager.activateExtension() }
            } else if serviceIsOutOfDate {
                Button("Update") { Task { await prepareExtensionAction(.update) } }
            } else {
                Button("Deactivate") { Task { await prepareExtensionAction(.deactivate) } }
            }
        }
        .padding()
    }

    private var connectionStatusRow: some View {
        HStack {
            Circle()
                .fill(statusColor)
                .frame(width: 10, height: 10)
            Text(statusText)
                .font(.headline)
            Spacer()
            Button("Resync") { xpcClient.requestResync() }
                .disabled(!xpcClient.isConnected)
            Button("Quit GUI") { NSApplication.shared.terminate(nil) }
        }
        .padding()
    }

    private var versionRow: some View {
        let marketing = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "?"
        return HStack {
            Text("Version \(marketing) (\(BuildInfo.gitHash))")
                .font(.caption)
                .foregroundStyle(.tertiary)
            Spacer()
            Button("Check for updates") {
                openUpdatePage()
            }
            .font(.caption)
            .buttonStyle(.plain)
            .foregroundStyle(Color.accentColor)
        }
        .padding()
    }

    private func openUpdatePage() {
        let cleanHash = BuildInfo.gitHash.trimmingCharacters(in: CharacterSet(charactersIn: "+"))
        var components = URLComponents(string: "https://craigjbass.github.io/clearancekit/update.html")
        components?.queryItems = [URLQueryItem(name: "sha", value: cleanHash)]
        guard let url = components?.url else { return }
        NSWorkspace.shared.open(url)
    }

    private var statusColor: Color {
        if xpcClient.isConnected && !xpcClient.isServiceReady { return .orange }
        return xpcClient.isConnected ? .green : .red
    }

    private var statusText: String {
        if xpcClient.isConnected && !xpcClient.isServiceReady { return "Initializing..." }
        if xpcClient.isConnected { return "Connected" }
        switch xpcClient.reconnectStatus {
        case .retrying: return "Disconnected"
        case .failing: return "Disconnected — cannot reach the system extension. Check that it is activated."
        }
    }

    private func prepareExtensionAction(_ action: ExtensionAction) async {
        guard !jailStore.userRules.isEmpty else {
            executeExtensionAction(action)
            return
        }
        do throws(ServiceReadError) {
            activeJailedProcesses = .loaded(try await xpcClient.fetchActiveJailedProcesses())
        } catch {
            activeJailedProcesses = .failed(error)
        }
        pendingExtensionAction = action
    }

    private func executeExtensionAction(_ action: ExtensionAction) {
        switch action {
        case .deactivate: extensionManager.deactivateExtension()
        case .update: extensionManager.replaceExtension()
        }
    }
}

// MARK: - JailBreakWarningView

private struct JailBreakWarningView: View {
    let action: ExtensionAction
    let activeJailedProcesses: ProcessListState
    let onProceed: () -> Void
    let onCancel: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label("Active Jails Will Be Paused", systemImage: "exclamationmark.triangle.fill")
                .font(.title2.bold())
                .foregroundStyle(.orange)

            Text("\(actionLabel) will pause jail enforcement temporarily until clearancekit opfilter reloads.")

            Divider()

            jailedProcessSummary

            Spacer(minLength: 0)

            HStack {
                Spacer()
                Button("Cancel", role: .cancel, action: onCancel)
                    .keyboardShortcut(.cancelAction)
                Button(actionLabel, action: onProceed)
                    .buttonStyle(.borderedProminent)
            }
        }
        .padding(24)
        .frame(width: 440)
    }

    @ViewBuilder
    private var jailedProcessSummary: some View {
        switch activeJailedProcesses {
        case .loading:
            ProgressView()
        case .failed(let failure):
            Label("ClearanceKit could not check for running jailed processes. Some may be running.", systemImage: "exclamationmark.triangle")
                .foregroundStyle(.orange)
            Text(failure.localizedDescription)
                .font(.caption)
                .foregroundStyle(.secondary)
        case .loaded(let processes) where processes.isEmpty:
            Text("No jailed processes are currently running.")
                .foregroundStyle(.secondary)
        case .loaded(let processes):
            Text("Currently running jailed processes:")
                .font(.headline)
            ScrollView {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(processes, id: \.pid) { process in
                        HStack {
                            Text(URL(fileURLWithPath: process.path).lastPathComponent)
                                .font(.body.monospaced())
                            Spacer()
                            Text("PID \(process.pid)")
                                .foregroundStyle(.secondary)
                                .font(.caption)
                        }
                        .padding(.horizontal, 8)
                    }
                }
                .padding(.vertical, 4)
            }
            .frame(maxHeight: 180)
            .background(Color(NSColor.textBackgroundColor).opacity(0.5))
            .clipShape(RoundedRectangle(cornerRadius: 6))
        }
    }

    private var actionLabel: String {
        switch action {
        case .deactivate: return "Deactivate"
        case .update: return "Update"
        }
    }
}


#Preview {
    ContentView()
}
