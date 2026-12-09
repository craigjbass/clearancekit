import Testing

@Suite("MITRE technique catalog")
struct MITRETechniqueCatalogTests {
    private func identifier(_ text: String) -> MITRETechniqueID {
        MITRETechniqueID(text)!
    }

    @Test("finds an active technique")
    func findsActiveTechnique() {
        let technique = MITRETechniqueCatalog.technique(for: identifier("T1005"))
        #expect(technique == MITRETechnique(identifier: "T1005", name: "Data from Local System", status: .active))
    }

    @Test("finds an active sub-technique")
    func findsActiveSubTechnique() {
        let technique = MITRETechniqueCatalog.technique(for: identifier("T1556.003"))
        #expect(technique == MITRETechnique(identifier: "T1556.003", name: "Pluggable Authentication Modules", status: .active))
    }

    @Test("finds a revoked technique")
    func findsRevokedTechnique() {
        let technique = MITRETechniqueCatalog.technique(for: identifier("T1002"))
        #expect(technique == MITRETechnique(identifier: "T1002", name: "Data Compressed", status: .revoked))
    }

    @Test("returns nil for an unknown technique")
    func returnsNilForUnknownTechnique() {
        #expect(MITRETechniqueCatalog.technique(for: identifier("T9999")) == nil)
    }

    @Test("lines carry names and warnings")
    func linesCarryNamesAndWarnings() {
        let lines = MITRETechniqueLine.lines(for: [identifier("T1005"), identifier("T9999"), identifier("T1002")])
        #expect(lines == [
            MITRETechniqueLine(identifier: "T1005", name: "Data from Local System", warning: nil),
            MITRETechniqueLine(identifier: "T9999", name: nil, warning: .unknown),
            MITRETechniqueLine(identifier: "T1002", name: "Data Compressed", warning: .revoked),
        ])
    }

    @Test("lines warn about a deprecated technique")
    func linesWarnAboutDeprecatedTechnique() {
        let deprecatedIdentifier = MITRETechniqueCatalogData.techniques.first { $0.status == .deprecated }!.identifier
        let lines = MITRETechniqueLine.lines(for: [identifier(deprecatedIdentifier)])
        #expect(lines.first?.warning == .deprecated)
    }

    @Test("label joins identifier and name")
    func labelJoinsIdentifierAndName() {
        #expect(MITRETechniqueLine.label(for: identifier("T1005")) == "T1005 Data from Local System")
    }

    @Test("label is the bare identifier when unknown")
    func labelIsBareIdentifierWhenUnknown() {
        #expect(MITRETechniqueLine.label(for: identifier("T9999")) == "T9999")
    }
}
