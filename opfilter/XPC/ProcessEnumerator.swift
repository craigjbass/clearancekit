//
//  ProcessEnumerator.swift
//  opfilter
//

import Foundation
import Security

enum ProcessEnumerator {
    static func enumerate(pids: Set<pid_t>) -> [RunningProcessInfo] {
        pids.compactMap(runningProcessInfo(forPID:))
    }

    private static func runningProcessInfo(forPID pid: pid_t) -> RunningProcessInfo? {
        guard pid > 0 else { return nil }
        var bsdInfo = proc_bsdinfo()
        guard proc_pidinfo(
            pid, PROC_PIDTBSDINFO, 0,
            &bsdInfo, Int32(MemoryLayout<proc_bsdinfo>.size)
        ) > 0 else { return nil }

        var pathBuffer = [CChar](repeating: 0, count: Int(MAXPATHLEN))
        guard proc_pidpath(pid, &pathBuffer, UInt32(MAXPATHLEN)) > 0 else { return nil }
        let path = String(cString: pathBuffer)
        guard !path.isEmpty else { return nil }

        let (teamID, signingID) = codeSigningIDs(forPID: pid)

        return RunningProcessInfo(
            pid: pid,
            pidVersion: 0,
            parentPID: Int32(bsdInfo.pbi_ppid),
            parentPIDVersion: 0,
            path: path,
            teamID: teamID,
            signingID: signingID,
            uid: bsdInfo.pbi_uid,
            gid: bsdInfo.pbi_gid,
            lifecycle: .running
        )
    }

    private static func codeSigningIDs(forPID pid: pid_t) -> (teamID: String, signingID: String) {
        guard let code = secCode(forPID: pid) else { return ("", "") }
        return codeSigningInfo(for: code)
    }
}
