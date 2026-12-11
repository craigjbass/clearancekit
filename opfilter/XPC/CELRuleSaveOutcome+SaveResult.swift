//
//  CELRuleSaveOutcome+SaveResult.swift
//  opfilter
//

import Foundation

extension CELRuleSaveOutcome {
    private enum Field {
        static let appliesPath = "applies.path"
        static let appliesWhen = "applies.when"
        static let evaluate = "evaluate"
        static let authorizationSessionSeconds = "authorizationSessionSeconds"
        static let title = "title"
    }

    private static let invalidSessionDurationText = "the session length must be a finite number greater than zero"
    private static let emptyTitleText = "the title is empty"

    convenience init(saveResult: CELRuleSaveResult) {
        switch saveResult {
        case .saved:
            self.init(kind: .saved)
        case .duplicateID:
            self.init(kind: .duplicateID)
        case .ruleNotFound:
            self.init(kind: .ruleNotFound)
        case .reservedRuleID:
            self.init(kind: .reservedRuleID)
        case .rejected(.invalidPath(let error)):
            self.init(kind: .rejected, field: Field.appliesPath, errorText: String(describing: error))
        case .rejected(.appliesCondition(let error)):
            self.init(kind: .rejected, field: Field.appliesWhen, errorText: String(describing: error))
        case .rejected(.appliesConditionIssue(let issue)):
            self.init(kind: .rejected, field: Field.appliesWhen, errorText: String(describing: issue))
        case .rejected(.evaluation(let error)):
            self.init(kind: .rejected, field: Field.evaluate, errorText: String(describing: error))
        case .invalidAuthorizationSessionDuration:
            self.init(kind: .rejected, field: Field.authorizationSessionSeconds, errorText: Self.invalidSessionDurationText)
        case .emptyTitle:
            self.init(kind: .rejected, field: Field.title, errorText: Self.emptyTitleText)
        }
    }
}
