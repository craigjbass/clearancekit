//
//  Mail.swift
//  clearancekit
//

import Foundation

private let mailCoreSignatures: [ProcessSignature] = [
    apple("com.apple.mail"),
    apple("com.apple.email.maild"),
    apple("com.apple.MailCacheDelete"),
    apple("com.apple.MailServiceAgent"),
    apple("com.apple.MailTrafficAgent"),
    apple("com.apple.mail.XPCHelper"),
    apple("com.apple.exchange.exchangesyncd"),
    apple("com.apple.accountsd"),
    apple("com.apple.IMCore"),
    apple("com.apple.textunderstandingd"),
]

private let mailSpotlightSignatures: [ProcessSignature] = [
    apple("com.apple.mds_stores"),
    apple("com.apple.Spotlight"),
    apple("com.apple.mail.SpotlightIndexExtension"),
    apple("com.apple.suggestd"),
]

private let mailCategorizationSignatures: [ProcessSignature] = [
    apple("com.apple.campo"),
]

// secinitd and containermanagerd are covered by the global allowlist. WebKit services are checked as Mail.
private let mailSandboxSignatures: [ProcessSignature] = [
    apple("com.apple.syncdefaultsd"),
]

private let mailQuickLookSignatures: [ProcessSignature] = [
    apple("com.apple.quicklook.ThumbnailsAgent"),
    apple("com.apple.quicklook.thumbnail.ImageExtension"),
]

private let mailStorageManagementSignatures: [ProcessSignature] = [
    apple("com.apple.StorageManagement.Service"),
    apple("com.apple.STMExtension.Mail"),
]

let mailPreset = AppPreset(
    id: "mail-data-protection",
    appName: "Mail",
    appBundlePath: "/System/Applications/Mail.app",
    description: "Prevents other processes from reading your Mail store, attachments, and account data. Only Mail and its sync agents may open files in the Mail data directories.",
    rules: [
        FAARule(
            id: UUID(uuidString: "A1B2C3D4-0003-0001-0001-000000000001")!,
            protectedPathPrefix: "/Users/*/Library/Mail",
            allowedSignatures: mailCoreSignatures + mailSpotlightSignatures + mailCategorizationSignatures + mailStorageManagementSignatures
        ),
        FAARule(
            id: UUID(uuidString: "A1B2C3D4-0003-0001-0001-000000000002")!,
            protectedPathPrefix: "/Users/*/Library/Containers/com.apple.mail",
            allowedSignatures: mailCoreSignatures + mailSandboxSignatures + mailQuickLookSignatures
        ),
        FAARule(
            id: UUID(uuidString: "A1B2C3D4-0003-0001-0001-000000000003")!,
            protectedPathPrefix: "/Users/*/Library/Group Containers/group.com.apple.mail.shared",
            allowedSignatures: mailCoreSignatures
        ),
    ].map { FAARuleTranslator.definition(for: $0) }
)
