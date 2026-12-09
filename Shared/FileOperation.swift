//
//  FileOperation.swift
//  Shared
//

enum FileOperationPathCount {
    case onePath
    case twoPaths
}

enum FileOperation: String, CaseIterable, Codable {
    case open     = "open"
    case rename   = "rename"
    case unlink   = "unlink"
    case link     = "link"
    case create   = "create"
    case truncate = "truncate"
    case copyfile      = "copyfile"
    case readdir       = "readdir"
    case exchangedata  = "exchangedata"
    case clone         = "clone"

    var pathCount: FileOperationPathCount {
        switch self {
        case .open, .unlink, .create, .truncate, .readdir:
            return .onePath
        case .rename, .link, .copyfile, .exchangedata, .clone:
            return .twoPaths
        }
    }
}
