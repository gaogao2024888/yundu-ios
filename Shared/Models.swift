import Foundation
import CryptoKit

struct VNode: Codable, Identifiable, Hashable {
    var id: String
    var name: String
    var type: String
    var outJSON: String

    var outDict: [String: Any] {
        guard let d = outJSON.data(using: .utf8),
              let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any] else { return [:] }
        return o
    }

    var server: String { outDict["server"] as? String ?? "" }
    var port: Int { (outDict["server_port"] as? NSNumber)?.intValue ?? 0 }

    static func == (a: VNode, b: VNode) -> Bool { a.id == b.id }
    func hash(into h: inout Hasher) { h.combine(id) }

    static func make(name: String, type: String, out: [String: Any]) -> VNode? {
        guard let d = try? JSONSerialization.data(withJSONObject: out, options: [.sortedKeys]) else { return nil }
        let js = String(data: d, encoding: .utf8) ?? ""
        let id = (js + "|" + name).md5hex
        return VNode(id: id, name: name, type: type, outJSON: js)
    }
}

extension String {
    var md5hex: String {
        Insecure.MD5.hash(data: Data(self.utf8)).map { String(format: "%02x", $0) }.joined()
    }
    var trimmed: String { trimmingCharacters(in: .whitespacesAndNewlines) }
}
