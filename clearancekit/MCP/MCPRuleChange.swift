//
//  MCPRuleChange.swift
//  clearancekit
//
//  Builds the CEL rule that an MCP add_rule, update_rule or remove_rule call asks for.
//
//  MCP-only constraints, where MCP behaviour differs from the GUI
//  (each one is tested in MCPOnlyConstraintsTests):
//  - A risky rule needs acknowledge_allow_risk: true instead of the allow-risk dialog.
//  - update_rule and remove_rule change only user rules.
//  - Touch ID is asked for at `initialize` (MCPSessionStore), not only per change.
//

import Foundation

private let ruleChangeParameters: [MCPParameter] = [.rule, .acknowledgeAllowRisk]

func mcpRuleToAdd(_ arguments: MCPArguments) throws -> CELRuleDefinition {
    try arguments.requireOnly(ruleChangeParameters)
    let definition = try checkedRuleDefinition(arguments)
    try requireAllowRiskAcknowledgement(for: definition, acknowledgement: try arguments.allowRiskAcknowledgement())
    return definition
}

func mcpRuleToUpdate(_ arguments: MCPArguments, userRules: [CELRuleDefinition]) throws -> CELRuleDefinition {
    try arguments.requireOnly(ruleChangeParameters)
    let definition = try checkedRuleDefinition(arguments)
    guard userRules.contains(where: { $0.id == definition.id }) else {
        throw MCPToolFailure.userRuleNotFound(definition.id)
    }
    try requireAllowRiskAcknowledgement(for: definition, acknowledgement: try arguments.allowRiskAcknowledgement())
    return definition
}

func mcpRuleToRemove(_ arguments: MCPArguments, userRules: [CELRuleDefinition]) throws -> CELRuleDefinition {
    let id = try arguments.requiredUUID(.id)
    guard let rule = userRules.first(where: { $0.id == id }) else {
        throw MCPToolFailure.userRuleNotFound(id)
    }
    return rule
}

/// Decodes the rule with the codec of the rule editor and runs the rule's own
/// test cases, so MCP refuses each rule that the editor refuses to save.
private func checkedRuleDefinition(_ arguments: MCPArguments) throws -> CELRuleDefinition {
    let text = try arguments.requiredNonEmptyString(.rule)
    let compiled: CompiledCELRuleDocument
    switch CELRuleJSONCodec.decodeCompiled(text) {
    case .success(let decoded):
        compiled = decoded
    case .failure(let error):
        throw MCPToolFailure.invalidRuleJSON(error)
    }
    let failedTestLines = failedTestLines(of: compiled)
    guard failedTestLines.isEmpty else { throw MCPToolFailure.ruleTestsFailed(failedTestLines) }
    return compiled.definition
}

private func failedTestLines(of compiled: CompiledCELRuleDocument) -> [String] {
    let tests = compiled.definition.tests
    let results = CELRuleTestRunner.run(tests, against: compiled.rule)
    return zip(tests, results).enumerated().compactMap { index, pair in
        CELRuleJSONErrorText.testReportLine(for: CELRuleEditorTestReport(
            index: index,
            label: CELRuleJSONEditorState.testCaseLabel(of: pair.0, at: index),
            expected: pair.0.expected,
            result: pair.1,
            location: .field(path: "tests[\(index)]")
        ))
    }
}
