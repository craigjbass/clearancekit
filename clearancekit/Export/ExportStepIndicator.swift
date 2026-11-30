//
//  ExportStepIndicator.swift
//  clearancekit
//

import SwiftUI
import AppKit

protocol ExportStep: CaseIterable, Equatable, RawRepresentable where RawValue == Int, AllCases: BidirectionalCollection {
    var title: String { get }
}

struct ExportStepIndicator<Step: ExportStep>: View {
    let currentStep: Step

    var body: some View {
        HStack(spacing: 0) {
            ForEach(Array(Step.allCases), id: \.rawValue) { step in
                HStack(spacing: 6) {
                    ZStack {
                        Circle()
                            .fill(step.rawValue <= currentStep.rawValue ? Color.accentColor : Color.secondary.opacity(0.3))
                            .frame(width: 22, height: 22)
                        Text("\(step.rawValue)")
                            .font(.caption.bold())
                            .foregroundStyle(.white)
                    }
                    Text(step.title)
                        .font(.caption)
                        .foregroundStyle(step == currentStep ? .primary : .secondary)
                }
                if step != Step.allCases.last {
                    Rectangle()
                        .fill(Color.secondary.opacity(0.25))
                        .frame(height: 1)
                        .frame(maxWidth: .infinity)
                        .padding(.horizontal, 8)
                }
            }
        }
        .padding()
        .background(Color(NSColor.windowBackgroundColor))
    }
}
