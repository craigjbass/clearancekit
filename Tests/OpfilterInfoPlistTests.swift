//
//  OpfilterInfoPlistTests.swift
//  clearancekitTests
//

import Foundation
import Testing

private struct OpfilterInfoPlist: Decodable {
    struct Extension: Decodable {
        struct Attributes: Decodable {
            let endpointSecurityMachServiceName: String

            enum CodingKeys: String, CodingKey {
                case endpointSecurityMachServiceName = "NSEndpointSecurityMachServiceName"
            }
        }

        let attributes: Attributes

        enum CodingKeys: String, CodingKey {
            case attributes = "NSExtensionAttributes"
        }
    }

    let endpointSecurityMachServiceName: String
    let systemExtension: Extension

    enum CodingKeys: String, CodingKey {
        case endpointSecurityMachServiceName = "NSEndpointSecurityMachServiceName"
        case systemExtension = "NSExtension"
    }
}

@Suite("opfilter Info.plist")
struct OpfilterInfoPlistTests {
    private static let bundlePrefixBuildSetting = "$(PRODUCT_BUNDLE_PREFIX)"
    private static let expectedMachServiceName = "\(bundlePrefixBuildSetting).opfilter"

    private static func loadPlist() throws -> OpfilterInfoPlist {
        let plistURL = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("opfilter/Info.plist")
        let plistContents = try Data(contentsOf: plistURL)
        return try PropertyListDecoder().decode(OpfilterInfoPlist.self, from: plistContents)
    }

    @Test("top-level mach service name uses the bundle prefix build setting and the opfilter suffix")
    func topLevelMachServiceNameUsesBuildSettingForm() throws {
        let plist = try Self.loadPlist()

        #expect(plist.endpointSecurityMachServiceName == Self.expectedMachServiceName)
    }

    @Test("extension attributes mach service name uses the bundle prefix build setting and the opfilter suffix")
    func extensionAttributesMachServiceNameUsesBuildSettingForm() throws {
        let plist = try Self.loadPlist()

        #expect(plist.systemExtension.attributes.endpointSecurityMachServiceName == Self.expectedMachServiceName)
    }

    @Test("mach service name with the bundle prefix expanded equals the XPC service name")
    func expandedMachServiceNameEqualsXPCServiceName() throws {
        let plist = try Self.loadPlist()

        let expandedMachServiceName = plist.endpointSecurityMachServiceName
            .replacingOccurrences(of: Self.bundlePrefixBuildSetting, with: SigningIdentity.bundlePrefix)

        #expect(expandedMachServiceName == XPCConstants.serviceName)
    }
}
