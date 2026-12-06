protocol CELCompiledExpression: Sendable {
    var resultType: CELType { get }
    func evaluate(_ context: CELEvaluationContext) -> Result<CELValue, CELError>
}
