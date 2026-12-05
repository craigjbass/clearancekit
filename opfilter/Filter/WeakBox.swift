//
//  WeakBox.swift
//  opfilter
//

import Foundation

final class WeakBox<T: AnyObject>: @unchecked Sendable {
    weak var value: T?
}
