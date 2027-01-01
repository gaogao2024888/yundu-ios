import Foundation

/// Parses subscription text (URI list / base64 URI list) into sing-box outbound nodes.
enum SubParser {

    static func b64(_ s: String) -> String {
        var t = s.replacingOccurrences(of: "\n", with: "").replacingOccurrences(of: "\r", with: "")
        t = t.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while t.count % 4 != 0 { t += "=" }
        guard let d = Data(base64Encoded: t, options: .ignoreUnknownCharacters) else { return "" }
        return String(data: d, encoding: .utf8) ?? ""
    }

    static func parse(_ text: String) -> [VNode] {
        let t = text.trimmed
        if t.isEmpty { return [] }
        var body = t
        if !t.contains("://") {
            let d = b64(t)
            if d.contains("://") { body = d }
        }
        var out: [VNode] = []
        var seen = Set<String>()
        for line in body.split(whereSeparator: { $0 == "\n" || $0 == "\r" }) {
            let l = String(line).trimmed
            guard l.contains("://") else { continue }
            if let n = parseLink(l), !seen.contains(n.id) {
                seen.insert(n.id)
                out.append(n)
            }
        }
        return out
    }

    static func parseLink(_ uri: String) -> VNode? {
        let low = uri.lowercased()
        if low.hasPrefix("vmess://") { return parseVmess(uri) }
        if low.hasPrefix("vless://") { return parseVless(uri) }
        if low.hasPrefix("trojan://") { return parseTrojan(uri) }
        if low.hasPrefix("ss://") { return parseSS(uri) }
        if low.hasPrefix("hysteria2://") || low.hasPrefix("hy2://") { return parseHy2(uri) }
        if low.hasPrefix("tuic://") { return parseTuic(uri) }
        return nil
    }

    // MARK: - helpers

    static func qdict(_ c: URLComponents) -> [String: String] {
        var q: [String: String] = [:]
        for it in c.queryItems ?? [] { q[it.name] = it.value ?? "" }
        return q
    }

    static func flag(_ v: String?) -> Bool {
        return ["1", "true", "yes", "on"].contains((v ?? "").lowercased())
    }

    static func transport(_ net: String, _ host: String, _ path: String, _ service: String) -> [String: Any]? {
        switch net.lowercased() {
        case "ws", "websocket":
            var t: [String: Any] = ["type": "ws", "path": path.isEmpty ? "/" : path]
            if !host.isEmpty { t["headers"] = ["Host": host] }
            return t
        case "grpc":
            return ["type": "grpc", "service_name": service.isEmpty ? path : service]
        case "http", "h2":
            var t: [String: Any] = ["type": "http"]
            if !host.isEmpty { t["host"] = host.split(separator: ",").map { String($0).trimmed } }
            if !path.isEmpty { t["path"] = path }
            return t
        default:
            return nil
        }
    }

    static func tlsDict(_ q: [String: String], _ server: String, _ defaultName: String? = nil) -> [String: Any]? {
        let sec = (q["security"] ?? "").lowercased()
        if sec != "tls" && sec != "reality" { return nil }
        var t: [String: Any] = ["enabled": true]
        let sni = q["sni"] ?? ""
        t["server_name"] = sni.isEmpty ? (defaultName ?? server) : sni
        if sec == "reality" {
            t["reality"] = ["enabled": true, "public_key": q["pbk"] ?? "", "short_id": q["sid"] ?? ""]
            let fp = q["fp"] ?? ""
            t["utls"] = ["enabled": true, "fingerprint": fp.isEmpty ? "chrome" : fp]
        } else if let fp = q["fp"], !fp.isEmpty {
            t["utls"] = ["enabled": true, "fingerprint": fp]
        }
        if let alpn = q["alpn"], !alpn.isEmpty {
            t["alpn"] = alpn.split(separator: ",").map(String.init)
        }
        if flag(q["allowInsecure"]) || flag(q["insecure"]) { t["insecure"] = true }
        return t
    }

    // MARK: - protocols

    static func parseVmess(_ uri: String) -> VNode? {
        let body = String(uri.dropFirst(8))
        let txt = b64(body)
        if txt.isEmpty { return nil }
        guard let d = txt.data(using: .utf8),
              let j = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
              let server = j["add"] as? String, !server.isEmpty else { return nil }
        let port = Int("\(j["port"] ?? "")") ?? 0
        let uuid = j["id"] as? String ?? ""
        if port == 0 || uuid.isEmpty { return nil }
        let name = j["ps"] as? String ?? server
        let net = j["net"] as? String ?? "tcp"
        let host = j["host"] as? String ?? ""
        let path = j["path"] as? String ?? ""
        var out: [String: Any] = ["type": "vmess", "server": server, "server_port": port, "uuid": uuid,
                                  "alter_id": Int("\(j["aid"] ?? 0)") ?? 0,
                                  "security": j["scy"] as? String ?? "auto"]
        if let tr = transport(net, host, path, path) { out["transport"] = tr }
        let tlsOn = (j["tls"] as? String ?? "").lowercased().contains("tls")
        if tlsOn {
            var t: [String: Any] = ["enabled": true]
            let sni = j["sni"] as? String ?? ""
            t["server_name"] = sni.isEmpty ? (host.isEmpty ? server : host) : sni
            if let alpn = j["alpn"] as? String, !alpn.isEmpty { t["alpn"] = alpn.split(separator: ",").map(String.init) }
            if let fp = j["fp"] as? String, !fp.isEmpty { t["utls"] = ["enabled": true, "fingerprint": fp] }
            out["tls"] = t
        }
        return VNode.make(name: name, type: "vmess", out: out)
    }

    static func parseVless(_ uri: String) -> VNode? {
        guard let c = URLComponents(string: uri), let host = c.host, let port = c.port else { return nil }
        let uuid = (c.user ?? "").removingPercentEncoding ?? (c.user ?? "")
        if uuid.isEmpty { return nil }
        let q = qdict(c)
        var out: [String: Any] = ["type": "vless", "server": host, "server_port": port, "uuid": uuid]
        let fl = q["flow"] ?? ""
        if fl.hasPrefix("xtls-rprx-vision") { out["flow"] = "xtls-rprx-vision" }
        if let t = tlsDict(q, host, q["host"] ?? host) { out["tls"] = t }
        let net = q["type"] ?? q["network"] ?? "tcp"
        if let tr = transport(net, q["host"] ?? "", q["path"] ?? "", q["serviceName"] ?? "") { out["transport"] = tr }
        let name = (c.fragment ?? "").removingPercentEncoding ?? ""
        return VNode.make(name: name.isEmpty ? host : name, type: "vless", out: out)
    }

    static func parseTrojan(_ uri: String) -> VNode? {
        guard let c = URLComponents(string: uri), let host = c.host, let port = c.port else { return nil }
        var pw = (c.user ?? "").removingPercentEncoding ?? (c.user ?? "")
        if let p = c.password, !p.isEmpty { pw += ":" + ((p.removingPercentEncoding) ?? p) }
        if pw.isEmpty { return nil }
        var q = qdict(c)
        if q["security"] == nil { q["security"] = "tls" }
        var out: [String: Any] = ["type": "trojan", "server": host, "server_port": port, "password": pw]
        if let t = tlsDict(q, host) { out["tls"] = t }
        if let tr = transport(q["type"] ?? "tcp", q["host"] ?? "", q["path"] ?? "", q["serviceName"] ?? "") { out["transport"] = tr }
        let name = (c.fragment ?? "").removingPercentEncoding ?? ""
        return VNode.make(name: name.isEmpty ? host : name, type: "trojan", out: out)
    }

    static func parseSS(_ uri: String) -> VNode? {
        var body = String(uri.dropFirst(5))
        var name = ""
        if let i = body.firstIndex(of: "#") {
            name = String(body[body.index(after: i)...]).removingPercentEncoding ?? ""
            body = String(body[..<i])
        }
        var qs = ""
        if let i = body.firstIndex(of: "?") {
            qs = String(body[body.index(after: i)...])
            body = String(body[..<i])
        }
        var userinfo = "", hostport = ""
        if let i = body.lastIndex(of: "@") {
            userinfo = String(body[..<i]); hostport = String(body[body.index(after: i)...])
            if !userinfo.contains(":") { userinfo = b64(userinfo) }
            userinfo = userinfo.removingPercentEncoding ?? userinfo
        } else {
            let dec = b64(body)
            guard let i = dec.lastIndex(of: "@") else { return nil }
            userinfo = String(dec[..<i]); hostport = String(dec[dec.index(after: i)...])
        }
        guard let ci = userinfo.firstIndex(of: ":") else { return nil }
        let method = String(userinfo[..<ci]).trimmed
        let pwd = String(userinfo[userinfo.index(after: ci)...])
        guard let hi = hostport.lastIndex(of: ":") else { return nil }
        var host = String(hostport[..<hi]); if host.hasPrefix("[") && host.hasSuffix("]") { host = String(host.dropFirst().dropLast()) }
        guard let port = Int(hostport[hostport.index(after: hi)...]) else { return nil }
        if host.isEmpty || method.isEmpty || port == 0 { return nil }
        var out: [String: Any] = ["type": "shadowsocks", "server": host, "server_port": port, "method": method, "password": pwd]
        if let items = URLComponents(string: "x://x?" + qs)?.queryItems {
            if let pl = items.first(where: { $0.name == "plugin" })?.value, !pl.isEmpty {
                let parts = pl.split(separator: ";").map(String.init)
                out["plugin"] = parts[0]
                if parts.count > 1 { out["plugin_opts"] = parts[1...].joined(separator: ";") }
            }
        }
        return VNode.make(name: name.isEmpty ? host : name, type: "shadowsocks", out: out)
    }

    static func parseHy2(_ uri: String) -> VNode? {
        guard let c = URLComponents(string: uri), let host = c.host, let port = c.port else { return nil }
        var pw = (c.user ?? "").removingPercentEncoding ?? (c.user ?? "")
        if let p = c.password, !p.isEmpty { pw += ":" + ((p.removingPercentEncoding) ?? p) }
        let q = qdict(c)
        var out: [String: Any] = ["type": "hysteria2", "server": host, "server_port": port, "password": pw]
        var t: [String: Any] = ["enabled": true]
        let sni = q["sni"] ?? ""
        t["server_name"] = sni.isEmpty ? host : sni
        if flag(q["insecure"]) || flag(q["allowInsecure"]) { t["insecure"] = true }
        if let a = q["alpn"], !a.isEmpty { t["alpn"] = a.split(separator: ",").map(String.init) }
        out["tls"] = t
        if let ob = q["obfs"], !ob.isEmpty {
            var o: [String: Any] = ["type": ob]
            if let op = q["obfs-password"], !op.isEmpty { o["password"] = op }
            out["obfs"] = o
        }
        let name = (c.fragment ?? "").removingPercentEncoding ?? ""
        return VNode.make(name: name.isEmpty ? host : name, type: "hysteria2", out: out)
    }

    static func parseTuic(_ uri: String) -> VNode? {
        guard let c = URLComponents(string: uri), let host = c.host, let port = c.port else { return nil }
        let uuid = (c.user ?? "").removingPercentEncoding ?? (c.user ?? "")
        let pw = (c.password ?? "").removingPercentEncoding ?? (c.password ?? "")
        if uuid.isEmpty { return nil }
        let q = qdict(c)
        var out: [String: Any] = ["type": "tuic", "server": host, "server_port": port, "uuid": uuid, "password": pw,
                                  "congestion_control": q["congestion_control"] ?? "bbr",
                                  "udp_relay_mode": q["udp_relay_mode"] ?? "native"]
        var t: [String: Any] = ["enabled": true]
        let sni = q["sni"] ?? ""
        t["server_name"] = sni.isEmpty ? host : sni
        t["alpn"] = (q["alpn"] ?? "h3").split(separator: ",").map(String.init)
        if flag(q["allow_insecure"]) || flag(q["insecure"]) { t["insecure"] = true }
        out["tls"] = t
        let name = (c.fragment ?? "").removingPercentEncoding ?? ""
        return VNode.make(name: name.isEmpty ? host : name, type: "tuic", out: out)
    }
}
