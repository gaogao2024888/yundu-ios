import Foundation

enum ConfigBuilder {
    /// Builds a sing-box config (tun inbound + node outbounds + urltest group).
    static func build(nodes: [VNode], selected: String? = nil, auto: Bool = true) -> [String: Any] {
        var outbounds: [[String: Any]] = []
        var tags: [String] = []
        for (i, n) in nodes.enumerated() {
            var ob = n.outDict
            ob["tag"] = "node-\(i)"
            outbounds.append(ob)
            tags.append("node-\(i)")
        }
        outbounds.append(["type": "direct", "tag": "direct"])
        var finalTag = tags.first ?? "direct"
        if let sel = selected, tags.contains(sel) {
            finalTag = sel
        } else if auto && tags.count > 1 {
            outbounds.append([
                "type": "urltest", "tag": "auto", "outbounds": tags,
                "url": "https://www.gstatic.com/generate_204",
                "interval": "3m", "tolerance": 50
            ])
            finalTag = "auto"
        }
        return [
            "log": ["level": "info"],
            "inbounds": [[
                "type": "tun", "tag": "tun-in",
                "address": ["172.19.0.1/30"],
                "auto_route": true,
                "strict_route": false,
                "stack": "system"
            ]],
            "outbounds": outbounds,
            "route": [
                "rules": [["action": "sniff"], ["ip_is_private": true, "outbound": "direct"]],
                "final": finalTag,
                "auto_detect_interface": true
            ],
            "dns": [
                "servers": [
                    ["tag": "dns-direct", "address": "https://223.5.5.5/dns-query", "detour": "direct"],
                    ["tag": "dns-proxy", "address": "https://1.1.1.1/dns-query", "detour": finalTag]
                ],
                "rules": [["outbound": "any", "server": "dns-direct"]],
                "final": "dns-proxy"
            ]
        ]
    }

    static func json(_ cfg: [String: Any]) -> String {
        guard let d = try? JSONSerialization.data(withJSONObject: cfg, options: [.sortedKeys]) else { return "{}" }
        return String(data: d, encoding: .utf8) ?? "{}"
    }
}
