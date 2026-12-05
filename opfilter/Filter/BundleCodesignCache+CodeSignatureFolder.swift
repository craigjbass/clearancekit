//
//  BundleCodesignCache+CodeSignatureFolder.swift
//  opfilter
//

import Foundation

extension BundleCodesignCache {
    private static let codeSignatureFolderMarker = "/_CodeSignature/"

    func invalidateIfInCodeSignatureFolder(_ path: String) {
        guard path.contains(Self.codeSignatureFolderMarker),
              let bundlePath = BundlePath.extract(from: path) else { return }
        invalidate(bundlePath: bundlePath)
    }
}
