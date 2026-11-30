import Foundation

struct LanHTTPMessage: Equatable {
    let status: Int
    let body: [UInt8]
    let contentType: String?
}

enum LanHTTPDecode: Equatable {
    case needMore
    case complete(LanHTTPMessage)
    case invalid
}

enum LanHTTP {
    static let maximumBodyBytes = 16_384

    static func encode(method: String, url: URL, headers: [String: String], body: [UInt8]?) -> [UInt8]? {
        guard url.scheme == "http", let host = url.host, let port = url.port, url.user == nil, url.query == nil else {
            return nil
        }
        var fields = headers
        if body != nil { fields["content-type"] = fields["content-type"] ?? "application/json" }
        if body != nil { fields["content-length"] = String(body?.count ?? 0) }
        fields["host"] = "\(host):\(port)"
        fields["connection"] = "close"
        var text = "\(method) \(url.path) HTTP/1.1\r\n"
        for key in fields.keys.sorted() {
            text += "\(key): \(fields[key] ?? "")\r\n"
        }
        text += "\r\n"
        var bytes = Array(text.utf8)
        if let body { bytes.append(contentsOf: body) }
        return bytes
    }

    static func decode(_ bytes: [UInt8], eof: Bool) -> LanHTTPDecode {
        guard let headerEnd = find(bytes, pattern: Array("\r\n\r\n".utf8)) else {
            if bytes.count > 8_192 || eof { return .invalid }
            return .needMore
        }
        let headerBytes = Array(bytes.prefix(headerEnd))
        guard let headerText = String(bytes: headerBytes, encoding: .utf8) else { return .invalid }
        let lines = headerText.components(separatedBy: "\r\n")
        guard let statusLine = lines.first else { return .invalid }
        let parts = statusLine.split(separator: " ")
        guard parts.count >= 2, parts[0] == "HTTP/1.1" || parts[0] == "HTTP/1.0",
              let status = Int(parts[1]), (100...599).contains(status) else { return .invalid }
        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { return .invalid }
            let name = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
            let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            guard !name.isEmpty, name.allSatisfy({ $0.isASCII }) else { return .invalid }
            headers[name] = value
        }
        let bodyStart = headerEnd + 4
        let contentType = headers["content-type"]
        if let rawLength = headers["content-length"] {
            guard let length = Int(rawLength), (0...maximumBodyBytes).contains(length) else { return .invalid }
            guard bytes.count >= bodyStart + length else { return eof ? .invalid : .needMore }
            return .complete(LanHTTPMessage(status: status, body: Array(bytes[bodyStart..<(bodyStart + length)]), contentType: contentType))
        }
        if headers["transfer-encoding"]?.lowercased().contains("chunked") == true {
            switch decodeChunks(Array(bytes.dropFirst(bodyStart)), eof: eof) {
            case .needMore: return .needMore
            case .invalid: return .invalid
            case .complete(let body):
                guard body.count <= maximumBodyBytes else { return .invalid }
                return .complete(LanHTTPMessage(status: status, body: body, contentType: contentType))
            }
        }
        let rest = Array(bytes.dropFirst(bodyStart))
        if rest.count > maximumBodyBytes { return .invalid }
        if eof { return .complete(LanHTTPMessage(status: status, body: rest, contentType: contentType)) }
        return .needMore
    }

    private static func decodeChunks(_ bytes: [UInt8], eof: Bool) -> ChunkDecode {
        var offset = 0
        var body = [UInt8]()
        while true {
            guard let lineEnd = find(Array(bytes.dropFirst(offset)), pattern: Array("\r\n".utf8)) else {
                return eof ? .invalid : .needMore
            }
            let line = Array(bytes[offset..<(offset + lineEnd)])
            guard let text = String(bytes: line, encoding: .ascii),
                  let size = Int(text.split(separator: ";").first ?? "", radix: 16),
                  (0...maximumBodyBytes).contains(size) else { return .invalid }
            offset += lineEnd + 2
            if size == 0 {
                return .complete(body)
            }
            guard bytes.count >= offset + size + 2 else { return eof ? .invalid : .needMore }
            body.append(contentsOf: bytes[offset..<(offset + size)])
            guard bytes[offset + size] == 13, bytes[offset + size + 1] == 10 else { return .invalid }
            offset += size + 2
            if body.count > maximumBodyBytes { return .invalid }
        }
    }

    private static func find(_ bytes: [UInt8], pattern: [UInt8]) -> Int? {
        guard pattern.count <= bytes.count else { return nil }
        var index = 0
        while index + pattern.count <= bytes.count {
            if Array(bytes[index..<(index + pattern.count)]) == pattern { return index }
            index += 1
        }
        return nil
    }
}

private enum ChunkDecode {
    case needMore
    case complete([UInt8])
    case invalid
}
