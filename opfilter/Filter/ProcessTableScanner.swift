//
//  ProcessTableScanner.swift
//  opfilter
//

import Foundation

enum ProcessTableScanner {
    static func scanRunningProcesses() -> [ProcessRecord] {
        let estimatedCount = proc_listallpids(nil, 0)
        guard estimatedCount > 0 else { return [] }

        var pids = [pid_t](repeating: 0, count: Int(estimatedCount) + 64)
        let actualCount = Int(proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.size)))
        guard actualCount > 0 else { return [] }

        let livePIDs = pids.prefix(actualCount).filter { $0 > 0 }
        var pidVersions: [pid_t: UInt32] = [:]
        pidVersions.reserveCapacity(livePIDs.count)
        for pid in livePIDs {
            if let version = pidVersion(of: pid) {
                pidVersions[pid] = version
            }
        }

        return livePIDs.compactMap { processRecord(forPID: $0, pidVersions: pidVersions) }
    }

    private static func processRecord(forPID pid: pid_t, pidVersions: [pid_t: UInt32]) -> ProcessRecord? {
        var bsdInfo = proc_bsdinfo()
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsdInfo, Int32(MemoryLayout<proc_bsdinfo>.size)) > 0 else { return nil }

        let parentPID = pid_t(bsdInfo.pbi_ppid)
        let identity = ProcessIdentity(pid: pid, pidVersion: pidVersions[pid] ?? 0)
        let parentIdentity = ProcessIdentity(pid: parentPID, pidVersion: pidVersions[parentPID] ?? 0)

        var pathBuffer = [CChar](repeating: 0, count: Int(MAXPATHLEN))
        let pathLength = proc_pidpath(pid, &pathBuffer, UInt32(MAXPATHLEN))
        let path = pathLength > 0 ? String(cString: pathBuffer) : ""

        let (teamID, signingID) = codeSigningIDs(forPID: pid)

        return ProcessRecord(identity: identity, parentIdentity: parentIdentity, path: path, teamID: teamID, signingID: signingID, uid: bsdInfo.pbi_uid, gid: bsdInfo.pbi_gid)
    }

    private static func codeSigningIDs(forPID pid: pid_t) -> (teamID: String, signingID: String) {
        guard let code = secCode(forPID: pid) else { return ("", "") }
        return codeSigningInfo(for: code)
    }

    private static func pidVersion(of pid: pid_t) -> UInt32? {
        var task = mach_port_t()
        guard task_name_for_pid(mach_task_self_, pid, &task) == KERN_SUCCESS else { return nil }
        defer { mach_port_deallocate(mach_task_self_, task) }

        var token = audit_token_t()
        var count = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<natural_t>.size)
        let result = withUnsafeMutablePointer(to: &token) { pointer in
            pointer.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { integerPointer in
                task_info(task, task_flavor_t(TASK_AUDIT_TOKEN), integerPointer, &count)
            }
        }
        guard result == KERN_SUCCESS else { return nil }
        return token.val.7
    }
}
