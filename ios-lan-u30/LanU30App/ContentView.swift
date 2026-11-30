import Security
import SwiftUI

@main
struct LanU30App: App {
    var body: some Scene {
        WindowGroup {
            ContentView()
        }
    }
}

struct ContentView: View {
    @State private var host = ""
    @State private var pairPort = ""
    @State private var controlPort = ""
    @State private var pcmPort = ""
    @State private var code = ""
    @State private var keepAddress = false
    @State private var message = "尚未连接。填写地址后才会访问局域网。中继保持关闭。"
    @State private var snapshot: HealthSnapshot?
    @State private var busy = false
    @State private var pairedSecret: String = ""
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    private let defaults = UserDefaults.standard
    private let keychain = KeychainSecretStore(service: Bundle.main.bundleIdentifier ?? "local.placeholder.lanu30")

    var body: some View {
        GeometryReader { proxy in
            let split = DuoLayout.mode(
                containerWidth: proxy.size.width,
                horizontalRegular: proxy.size.width >= 700,
                accessibilityText: dynamicTypeSize.isAccessibilitySize
            )
            if split == .split {
                HStack(alignment: .top, spacing: 0) {
                    form.frame(maxWidth: 420)
                    Divider()
                    result.frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            } else {
                ScrollView {
                    form
                    result
                }
            }
        }
    }

    private var form: some View {
        Form {
            Section {
                Text("本机 U30 只连接你确认过的局域网地址。默认不访问中继、更新服务器或反馈服务。宽窗口分成地址和结果两栏，这是本仓库对 iPhone Duo 的窗口适配，不按机型名切换。")
                    .font(.footnote)
            }
            Section("这台 U30") {
                Button("填入 USB 地址与 R23 端口") { applyPreset() }
                    .frame(minHeight: 44)
                TextField("IPv4", text: $host)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.numbersAndPunctuation)
                TextField("配对端口", text: $pairPort).keyboardType(.numberPad)
                TextField("控制端口", text: $controlPort).keyboardType(.numberPad)
                TextField("音频端口，仅保存", text: $pcmPort).keyboardType(.numberPad)
                TextField("设备上显示的六位码", text: $code).keyboardType(.numberPad)
                Toggle("记住地址和端口", isOn: $keepAddress)
            }
            Section {
                Button(busy ? "正在连接" : "读取配对窗口并配对") { Task { await pair() } }
                    .disabled(busy)
                    .frame(minHeight: 44)
                Button("用已保存密钥读取健康状态") { Task { await health() } }
                    .disabled(busy)
                    .frame(minHeight: 44)
                Button("删除钥匙串密钥", role: .destructive) {
                    keychain.delete()
                    pairedSecret = ""
                    snapshot = nil
                    message = "已删除钥匙串中的配对密钥。"
                }
                .frame(minHeight: 44)
            }
        }
        .onAppear(perform: loadSaved)
    }

    private var result: some View {
        Form {
            Section("结果") {
                Text(message)
                if let snapshot {
                    LabeledContent("传输", value: snapshot.transport)
                    LabeledContent("网关类型", value: snapshot.agentKind)
                    LabeledContent("设备名", value: snapshot.deviceName)
                    LabeledContent("厂商", value: snapshot.manufacturer)
                    LabeledContent("型号", value: snapshot.model)
                    if let percent = snapshot.batteryPercent {
                        LabeledContent("电量", value: "\(percent)%")
                    }
                }
                Text("电话号码和 SIM 不进入界面。配对使用 Noise_XX，控制和音频使用 Noise_NNpsk0。握手失败不会改用明文。")
                    .font(.footnote)
            }
            Section("说明") {
                Text("中继默认关闭。空的 Relay 不会改用客户端自己填的地址，公网中继会被拒绝。配对注册只包含 local_mode 和本机生成的 32 字节密钥，六位码不是会话密钥。")
                Text("Required Notice: Copyright 2026 AirSIM contributors. AirSIM is licensed under the PolyForm Noncommercial License 1.0.0. Commercial use requires separate written permission from the copyright holder.")
                    .font(.caption2)
                Text("显示名不是官方客户端。云端没有签名，源码不能证明别人的 IPA 与此相同。")
                    .font(.caption2)
            }
        }
    }

    private func applyPreset() {
        host = U30USBPreset.host
        pairPort = U30USBPreset.pairingPort
        controlPort = U30USBPreset.controlPort
        pcmPort = U30USBPreset.pcmPort
        message = "已填入 USB 地址。还没有发送任何请求。"
    }

    private func loadSaved() {
        host = defaults.string(forKey: "lanu30.host") ?? ""
        pairPort = defaults.string(forKey: "lanu30.pair") ?? ""
        controlPort = defaults.string(forKey: "lanu30.control") ?? ""
        pcmPort = defaults.string(forKey: "lanu30.pcm") ?? ""
        if let stored = keychain.load() { pairedSecret = stored }
    }

    private func remember() {
        if keepAddress {
            defaults.set(host, forKey: "lanu30.host")
            defaults.set(pairPort, forKey: "lanu30.pair")
            defaults.set(controlPort, forKey: "lanu30.control")
            defaults.set(pcmPort, forKey: "lanu30.pcm")
        }
    }

    private func pair() async {
        busy = true
        defer { busy = false }
        snapshot = nil
        guard PairingProtocol.acceptCode(code) else {
            message = "六位码必须是设备当前窗口里的 6 个数字。"
            return
        }
        guard case .success(let infoURL) = PairingProtocol.endpoint(hostText: host, portText: pairPort, path: PairingProtocol.infoPath),
              let infoRequest = LanHTTP.encode(method: "GET", url: infoURL, headers: ["accept": "application/json"], body: nil) else {
            message = "地址必须是局域网 IPv4，配对端口由你确认。"
            return
        }
        let info = await LanSecureClient.roundTrip(url: infoURL, pattern: .xx, secret: [], request: infoRequest)
        guard case .http(let infoStatus, let infoBody, _) = info, infoStatus == 200 else {
            message = exchangeMessage(info, failure: "没有读到配对窗口。请先在设备 LuCI 里打开本次配对，并确认手机能访问该局域网地址。")
            return
        }
        guard case .success(let window) = PairingProtocol.parseInfo(infoBody) else {
            message = "返回的不是本仓库记录的配对会话，或窗口已过期。响应正文未保存。"
            return
        }
        var bytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
            message = "无法生成配对密钥，已取消。"
            return
        }
        guard case .success(let registration) = PairingProtocol.localRegistration(secret: bytes),
              let serverKey = Base64URL.decode(window.serverPublicKey) else {
            message = "本地注册数据无效，已取消。"
            return
        }
        let sealed: (clientPublicKey: String, sealed: String)
        do {
            sealed = try PairingSeal.seal(
                registration: registration,
                serverPublicKey: Data(serverKey),
                sessionID: window.sessionID,
                code: code
            )
        } catch {
            message = "配对加密失败，没有发送注册数据。"
            return
        }
        guard case .success(let body) = PairingProtocol.claimBody(
            sessionID: window.sessionID,
            clientPublicKey: sealed.clientPublicKey,
            sealedRegistration: sealed.sealed
        ), case .success(let claimURL) = PairingProtocol.endpoint(hostText: host, portText: pairPort, path: PairingProtocol.claimPath),
              let claimRequest = LanHTTP.encode(method: "POST", url: claimURL, headers: [:], body: [UInt8](body)) else {
            message = "配对加密失败，没有发送注册数据。"
            return
        }
        let claim = await LanSecureClient.roundTrip(url: claimURL, pattern: .xx, secret: [], request: claimRequest)
        guard case .http(let claimStatus, let claimBody, _) = claim else {
            message = exchangeMessage(claim, failure: "配对没有通过。密钥未保存。")
            return
        }
        switch PairingProtocol.readClaim(
            status: claimStatus, body: claimBody, secret: bytes,
            sessionID: window.sessionID, clientPublicKey: sealed.clientPublicKey
        ) {
        case .success(let route):
            let encoded = Base64URL.encode(bytes)
            guard keychain.save(encoded) else {
                message = "配对签名通过，但钥匙串没有保存密钥。请重试。"
                return
            }
            pairedSecret = encoded
            controlPort = String(route.controlPort)
            pcmPort = String(route.pcmPort)
            remember()
            message = "配对完成。控制端口 \(route.controlPort)，音频端口 \(route.pcmPort)。正在读取健康状态。"
            await health(secretBytes: bytes, offset: clockOffset(window.serverTimeMilliseconds))
        case .failure(.rejected("cloud_relay_rejected")):
            message = "设备拒绝了公网中继。本客户端不会另选地址，也不会改用明文。"
        case .failure(.rejected("relay_not_configured")):
            message = "设备没有可用的中继配置。空的 Relay 不会改用客户端带来的地址。"
        default:
            message = "配对没有通过端口签名。密钥未保存。"
        }
    }

    private func health(secretBytes: [UInt8]? = nil, offset: TimeInterval = 0) async {
        if secretBytes == nil { busy = true }
        defer { if secretBytes == nil { busy = false } }
        let material: [UInt8]
        if let secretBytes {
            material = secretBytes
        } else if let stored = Base64URL.decode(pairedSecret.isEmpty ? (keychain.load() ?? "") : pairedSecret) {
            material = stored
        } else {
            message = "钥匙串里没有配对密钥。"
            return
        }
        let encoded = Base64URL.encode(material)
        var nonceBytes = [UInt8](repeating: 0, count: 16)
        guard SecRandomCopyBytes(kSecRandomDefault, nonceBytes.count, &nonceBytes) == errSecSuccess else {
            message = "无法生成随机数，已取消健康查询。"
            return
        }
        let prepared = HealthProtocol.prepare(
            hostText: host,
            portText: controlPort,
            secretText: encoded,
            timestamp: Int64(Date().addingTimeInterval(offset).timeIntervalSince1970),
            nonce: Base64URL.encode(nonceBytes)
        )
        guard case .success(let request) = prepared,
              let bytes = LanHTTP.encode(method: "GET", url: request.url, headers: request.headers, body: nil) else {
            message = "健康查询地址无效。"
            return
        }
        let response = await LanSecureClient.roundTrip(url: request.url, pattern: .nnpsk0, secret: material, request: bytes)
        guard case .http(let status, let body, let contentType) = response else {
            message = exchangeMessage(response, failure: "健康查询没有到达设备。")
            return
        }
        let result = HealthProtocol.interpret(
            status: status, body: body, contentType: contentType,
            secret: request.secret, nonce: request.nonce
        )
        switch result {
        case .verified(let value):
            snapshot = value
            message = "身份证明通过。下面只显示非敏感字段。"
        case .httpStatus(let status):
            message = status == 401 ? "健康查询认证失败。密钥或时间不一致。" : "健康查询返回 HTTP \(status)。"
        case .identityRejected:
            message = "收到响应，但身份证明没有通过。"
        case .notHealthDocument:
            message = "没有收到健康文档。"
        case .responseTooLarge:
            message = "响应超过上限，已丢弃。"
        }
    }

    private func clockOffset(_ serverMilliseconds: Double?) -> TimeInterval {
        guard let serverMilliseconds else { return 0 }
        return serverMilliseconds / 1_000 - Date().timeIntervalSince1970
    }

    private func exchangeMessage(_ result: LanExchangeResult, failure: String) -> String {
        switch result {
        case .handshakeFailed:
            return "加密握手没有完成，连接已关闭。不会改用明文。"
        case .unreachable:
            return failure
        case .http:
            return failure
        }
    }
}
