//
//  AuthorizationRequestWindow.swift
//  clearancekit
//

import AppKit
import LocalAuthentication

@MainActor
final class AuthorizationRequestWindow: NSObject {
    static let shared = AuthorizationRequestWindow()

    struct AuthRequest {
        let processName: String
        let signingID: String
        let teamID: String
        let path: String
        let isWrite: Bool
        let remainingSeconds: Double
        let ancestors: [AncestorInfo]
        let protectedPaths: [String]
        let reply: (Bool) -> Void
    }

    private var panel: NSPanel?
    private var pendingRequests: [AuthRequest] = []
    private var countdownTimer: Timer?
    private var currentDeadline: Date?
    private var countdownLabel: NSTextField?

    func enqueue(_ request: AuthRequest) {
        pendingRequests.append(request)
        if panel == nil {
            showNext()
        }
    }

    private func showNext() {
        guard let request = pendingRequests.first else { return }
        currentDeadline = Date().addingTimeInterval(request.remainingSeconds)

        let width: CGFloat = 360
        let baseHeight: CGFloat = 120
        let ancestorHeight: CGFloat = 18
        let protectedPathLines = request.protectedPaths.count > 1 ? request.protectedPaths.count + 1 : 0
        let height = baseHeight + ancestorHeight * CGFloat(request.ancestors.count + protectedPathLines)

        let screen = NSScreen.main ?? NSScreen.screens[0]
        let origin = NSPoint(
            x: screen.visibleFrame.maxX - width - 8,
            y: screen.visibleFrame.maxY - height - 8
        )

        let newPanel = NSPanel(
            contentRect: NSRect(origin: origin, size: NSSize(width: width, height: height)),
            styleMask: [.nonactivatingPanel, .borderless, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        newPanel.level = .statusBar
        newPanel.isReleasedWhenClosed = false
        newPanel.backgroundColor = .clear
        newPanel.isOpaque = false
        newPanel.hasShadow = true
        newPanel.hidesOnDeactivate = false

        let effect = NSVisualEffectView()
        effect.material = .hudWindow
        effect.blendingMode = .behindWindow
        effect.state = .active
        effect.wantsLayer = true
        effect.layer?.cornerRadius = 12
        effect.layer?.masksToBounds = true

        // Biometric icon — fixed width, pinned top-left
        let iconView = NSImageView()
        iconView.translatesAutoresizingMaskIntoConstraints = false
        let iconConfig = NSImage.SymbolConfiguration(pointSize: 28, weight: .regular)
            .applying(NSImage.SymbolConfiguration(hierarchicalColor: .systemRed))
        iconView.image = NSImage(systemSymbolName: "touchid", accessibilityDescription: nil)?
            .withSymbolConfiguration(iconConfig)

        // Content stack — explicitly pinned to icon trailing so width is defined immediately
        let content = NSStackView()
        content.translatesAutoresizingMaskIntoConstraints = false
        content.orientation = .vertical
        content.alignment = .leading
        content.spacing = 3

        let accessKind = request.isWrite ? "Write" : "Read"
        let headline = NSTextField(labelWithString: "\(accessKind) access requested")
        headline.font = NSFont.systemFont(ofSize: 13, weight: .semibold)
        headline.textColor = .systemRed
        content.addArrangedSubview(headline)

        let pathLine = NSTextField(labelWithString: request.path)
        pathLine.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        pathLine.textColor = .secondaryLabelColor
        pathLine.lineBreakMode = .byTruncatingMiddle
        content.addArrangedSubview(pathLine)

        if request.protectedPaths.count > 1 {
            let protectedHeader = NSTextField(labelWithString: "Approving also covers these protected folders:")
            protectedHeader.font = NSFont.systemFont(ofSize: 11, weight: .medium)
            protectedHeader.textColor = .secondaryLabelColor
            content.addArrangedSubview(protectedHeader)
            for protectedPath in request.protectedPaths {
                let line = NSTextField(labelWithString: "• \(protectedPath)")
                line.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
                line.textColor = .secondaryLabelColor
                line.lineBreakMode = .byTruncatingMiddle
                content.addArrangedSubview(line)
            }
        }

        let shortName = URL(fileURLWithPath: request.processName).lastPathComponent
        let processLine = NSTextField(labelWithString: "\(shortName)  ·  \(request.signingID)  ·  \(request.teamID)")
        processLine.font = NSFont.systemFont(ofSize: 11)
        processLine.textColor = .secondaryLabelColor
        processLine.lineBreakMode = .byTruncatingMiddle
        content.addArrangedSubview(processLine)

        for ancestor in request.ancestors {
            let ancestorShortName = URL(fileURLWithPath: ancestor.path).lastPathComponent
            let line = NSTextField(labelWithString: "↑ \(ancestorShortName)  (\(ancestor.signingID))")
            line.font = NSFont.systemFont(ofSize: 11)
            line.textColor = .tertiaryLabelColor
            line.lineBreakMode = .byTruncatingMiddle
            content.addArrangedSubview(line)
        }

        let countdown = NSTextField(labelWithString: "")
        countdown.font = NSFont.systemFont(ofSize: 11)
        countdown.textColor = .tertiaryLabelColor
        content.addArrangedSubview(countdown)
        self.countdownLabel = countdown

        effect.addSubview(iconView)
        effect.addSubview(content)
        NSLayoutConstraint.activate([
            iconView.leadingAnchor.constraint(equalTo: effect.leadingAnchor, constant: 14),
            iconView.topAnchor.constraint(equalTo: effect.topAnchor, constant: 14),
            iconView.widthAnchor.constraint(equalToConstant: 32),

            content.leadingAnchor.constraint(equalTo: iconView.trailingAnchor, constant: 10),
            content.trailingAnchor.constraint(equalTo: effect.trailingAnchor, constant: -14),
            content.topAnchor.constraint(equalTo: effect.topAnchor, constant: 14),
        ])

        newPanel.contentView = effect
        newPanel.orderFront(nil)
        self.panel = newPanel

        startCountdown()
        runBiometrics(for: request)
    }

    private func startCountdown() {
        countdownTimer?.invalidate()
        countdownTimer = Timer.scheduledTimer(withTimeInterval: 0.1, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.updateCountdown()
            }
        }
    }

    private func updateCountdown() {
        guard let deadline = currentDeadline else { return }
        let remaining = deadline.timeIntervalSinceNow
        if remaining <= 0 {
            countdownLabel?.stringValue = "Timed out"
            finish(allowed: false)
            return
        }
        countdownLabel?.stringValue = String(format: "%.1fs remaining", remaining)
    }

    private func runBiometrics(for request: AuthRequest) {
        let context = LAContext()
        let protectedFolderCount = request.protectedPaths.count
        let coverage = protectedFolderCount > 1 ? " (covers \(protectedFolderCount) protected folders)" : ""
        let reason = "Authorize \(request.isWrite ? "write" : "read") access to \(request.path)\(coverage)"
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { [weak self] success, _ in
            Task { @MainActor in
                self?.finish(allowed: success)
            }
        }
    }

    private func finish(allowed: Bool) {
        guard let request = pendingRequests.first else { return }
        pendingRequests.removeFirst()
        countdownTimer?.invalidate()
        countdownTimer = nil
        panel?.orderOut(nil)
        panel = nil
        currentDeadline = nil
        countdownLabel = nil
        request.reply(allowed)
        if !pendingRequests.isEmpty {
            showNext()
        }
    }
}
