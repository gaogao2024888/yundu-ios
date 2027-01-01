import SwiftUI
import NetworkExtension

struct SubSource: Codable, Identifiable, Hashable {
    var id: String { url }
    var name: String
    var url: String
}

let builtInSources: [SubSource] = [
    SubSource(name: "freefq/free", url: "https://raw.githubusercontent.com/freefq/free/master/v2"),
    SubSource(name: "ermaozi/get_subscribe", url: "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt"),
    SubSource(name: "Pawdroid/Free-servers", url: "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub")
]

final class AppModel: ObservableObject {
    @Published var sources: [SubSource] = builtInSources
    @Published var current: SubSource = builtInSources[0]
    @Published var nodes: [VNode] = []
    @Published var selectedID: String? = nil
    @Published var status: String = "未连接"
    @Published var busy = false
    @Published var connected = false

    private var manager: NEVPNManager { NEVPNManager.shared() }

    init() {
        if let d = UserDefaults.standard.data(forKey: "sources"),
           let s = try? JSONDecoder().decode([SubSource].self, from: d), !s.isEmpty {
            sources = s
        }
        if let u = UserDefaults.standard.string(forKey: "currentURL"),
           let s = sources.first(where: { $0.url == u }) { current = s }
        loadNodes()
        NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: nil, queue: .main) { [weak self] _ in
            guard let self = self else { return }
            let st = self.manager.connection.status
            self.connected = (st == .connected)
            switch st {
            case .connected: self.status = "已连接"
            case .connecting: self.status = "连接中…"
            case .disconnecting: self.status = "断开中…"
            case .disconnected: self.status = "未连接"
            default: break
            }
        }
    }

    func loadNodes() {
        if let data = UserDefaults.standard.data(forKey: "nodes"),
           let arr = try? JSONDecoder().decode([VNode].self, from: data) { nodes = arr }
        if let s = UserDefaults.standard.string(forKey: "selected"), nodes.contains(where: { $0.id == s }) { selectedID = s }
    }

    func save() {
        if let d = try? JSONEncoder().encode(sources) { UserDefaults.standard.set(d, forKey: "sources") }
        UserDefaults.standard.set(current.url, forKey: "currentURL")
        if let d = try? JSONEncoder().encode(nodes) { UserDefaults.standard.set(d, forKey: "nodes") }
        UserDefaults.standard.set(selectedID, forKey: "selected")
    }

    func updateSubscription() {
        let urlStr = current.url.trimmed
        guard let url = URL(string: urlStr) else { status = "订阅链接无效"; return }
        busy = true
        status = "更新订阅中…"
        URLSession.shared.dataTask(with: url) { data, _, err in
            DispatchQueue.main.async {
                self.busy = false
                guard let data = data, let text = String(data: data, encoding: .utf8) ?? String(data: data, encoding: .isoLatin1) else {
                    self.status = "下载失败"; return
                }
                let ns = SubParser.parse(text)
                if ns.isEmpty { self.status = "解析到 0 个节点"; return }
                self.nodes = ns
                self.save()
                self.status = "已更新 \(ns.count) 个节点"
            }
        }.resume()
    }

    func connect() {
        guard !nodes.isEmpty else { status = "请先更新订阅"; return }
        var sel: String? = nil
        if let id = selectedID, let i = nodes.firstIndex(where: { $0.id == id }) { sel = "node-\(i)" }
        let cfgJson = ConfigBuilder.json(ConfigBuilder.build(nodes: nodes, selected: sel))
        manager.loadFromPreferences { err in
            if let err = err { self.status = "加载失败: \(err.localizedDescription)"; return }
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = "com.yundu.vlink.PacketTunnel"
            proto.serverAddress = "YunDu"
            proto.providerConfiguration = ["config": cfgJson]
            self.manager.protocolConfiguration = proto
            self.manager.localizedDescription = "云渡"
            self.manager.isEnabled = true
            self.manager.saveToPreferences { err in
                if let err = err { self.status = "保存失败: \(err.localizedDescription)"; return }
                self.manager.loadFromPreferences { _ in
                    do {
                        try self.manager.connection.startVPNTunnel(options: ["config": cfgJson as NSString])
                        self.status = "连接中…"
                    } catch {
                        self.status = "启动失败: \(error.localizedDescription)"
                    }
                }
            }
        }
    }

    func disconnect() {
        manager.connection.stopVPNTunnel()
        status = "未连接"
    }
}

struct ContentView: View {
    @StateObject var model = AppModel()
    private let ink = Color(red: 0.17, green: 0.16, blue: 0.15)
    private let seal = Color(red: 0.62, green: 0.23, blue: 0.19)

    var body: some View {
        ZStack {
            Color(red: 0.96, green: 0.94, blue: 0.90).ignoresSafeArea()
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 10) {
                    Text("渡")
                        .font(.system(size: 24, weight: .bold, design: .serif))
                        .foregroundColor(.white).frame(width: 42, height: 42)
                        .background(seal).cornerRadius(8)
                    VStack(alignment: .leading) {
                        Text("云渡").font(.system(size: 24, weight: .bold, design: .serif)).foregroundColor(ink)
                        Text("V L I N K  ·  静水流深，行稳致远").font(.caption)
                            .foregroundColor(Color(red: 0.54, green: 0.52, blue: 0.45))
                    }
                    Spacer()
                }.padding(.top, 6)

                HStack {
                    Menu {
                        ForEach(model.sources) { s in
                            Button(s.name) { model.current = s; model.save() }
                        }
                    } label: {
                        HStack { Text(model.current.name).lineLimit(1); Image(systemName: "chevron.down") }
                    }
                    Spacer()
                    Button("更新订阅") { model.updateSubscription() }.disabled(model.busy)
                }

                List(model.nodes) { n in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(n.name).lineLimit(1)
                            Text("\(n.type) · \(n.server):\(n.port)").font(.caption).foregroundColor(.secondary)
                        }
                        Spacer()
                        if model.selectedID == n.id {
                            Image(systemName: "checkmark").foregroundColor(seal)
                        }
                    }
                    .contentShape(Rectangle())
                    .onTapGesture {
                        model.selectedID = (model.selectedID == n.id ? nil : n.id)
                        model.save()
                    }
                }
                .listStyle(.plain)
                .background(Color(red: 0.98, green: 0.97, blue: 0.94))
                .cornerRadius(10)

                HStack {
                    Button(model.connected ? "断开" : "连接") {
                        if model.connected { model.disconnect() } else { model.connect() }
                    }
                    .buttonStyle(.borderedProminent).tint(seal)
                    Text(model.status).font(.footnote).foregroundColor(.secondary)
                    Spacer()
                    Text("\(model.nodes.count) 节点").font(.footnote).foregroundColor(.secondary)
                }
            }
            .padding(16)
        }
        .onAppear { model.loadNodes(); if model.nodes.isEmpty { model.updateSubscription() } }
    }
}

@main
struct YunDuApp: App {
    var body: some Scene {
        WindowGroup { ContentView() }
    }
}
