//
//  TTYNotifier.swift
//  opfilter
//

import Foundation
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "tty-notifier")

// MARK: - TTYNotifier

struct TTYNotifier {
    func writeDenial(path: String, ttyPath: String?) {
        guard let ttyPath else { return }
        guard let fh = FileHandle(forWritingAtPath: ttyPath) else {
            logger.info("TTYNotifier: Could not open the terminal of the denied process")
            return
        }
        defer { close(fh) }
        let msg = "\n⛔️ Access denied to \(path) by ClearanceKit. See the app for details.\n"
        do {
            try fh.write(contentsOf: Data(msg.utf8))
        } catch {
            logger.info("TTYNotifier: Could not write to the terminal of the denied process: \(String(describing: error), privacy: .private)")
            return
        }
        let pgrp = tcgetpgrp(fh.fileDescriptor)
        if pgrp > 0 {
            killpg(pgrp, SIGWINCH)
        }
    }

    private func close(_ fileHandle: FileHandle) {
        do {
            try fileHandle.close()
        } catch {
            logger.info("TTYNotifier: Could not close the terminal handle: \(String(describing: error), privacy: .private)")
        }
    }
}
