import SwiftUI
import UniformTypeIdentifiers

/// Minimal stock-device infrastructure screen. It is intentionally a separate
/// sheet so none of the acquisition, credential or export screens change.
struct StockDeviceSheet: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject var coordinator: SDStockDeviceCoordinator

    var body: some View {
        NavigationStack {
            StockDeviceView(coordinator: coordinator)
                .navigationTitle(L10n.text("Stock iPhone 设备"))
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button(L10n.text("完成")) { dismiss() }
                    }
                }
        }
    }
}

private struct StockDeviceView: View {
    @ObservedObject var coordinator: SDStockDeviceCoordinator
    @State private var importingPairing = false
    @State private var importingP12 = false
    @State private var importingProfile = false
    @State private var p12Data: Data?
    @State private var p12Name: String?
    @State private var profileData: Data?
    @State private var profileName: String?
    @State private var p12Password = ""
    @State private var bundleIDPreference = ""
    @State private var manualPort = ""
    @State private var localError: String?
    @State private var removingPairing = false
    @State private var removingSigning = false

    var body: some View {
        List {
            deviceSummary
            if let report = coordinator.lastReport {
                resultSection(report)
            }
            if let activity = coordinator.activity {
                Section {
                    HStack(spacing: 10) {
                        ProgressView()
                        Text(activity).foregroundStyle(.secondary)
                    }
                }
            }
            if let error = localError ?? coordinator.lastError, !error.isEmpty {
                Section {
                    Text(error)
                        .font(.footnote)
                        .foregroundStyle(.red)
                        .textSelection(.enabled)
                }
            }
            pairingSection
            signingSection
            tunnelSection
            connectionSection
            helperSection
            if let version = coordinator.backendVersion {
                Section { Text(version).font(.caption).foregroundStyle(.secondary) }
            }
        }
        .listStyle(.insetGrouped)
        .onAppear {
            if manualPort.isEmpty, let port = coordinator.manualPort { manualPort = String(port) }
        }
        .nativeFileImporter(isPresented: $importingPairing) { url in
            guard let url else { return }
            do {
                let data = try readImported(url, maximum: SDPairingParser.maximumBytes)
                try coordinator.importPairing(data)
                localError = nil
            } catch { localError = error.localizedDescription }
        }
        .nativeFileImporter(isPresented: $importingP12) { url in
            guard let url else { return }
            do {
                p12Data = try readImported(url, maximum: 8 * 1_048_576)
                p12Name = url.lastPathComponent
                localError = nil
            } catch { localError = error.localizedDescription }
        }
        .nativeFileImporter(isPresented: $importingProfile) { url in
            guard let url else { return }
            do {
                profileData = try readImported(url, maximum: 4 * 1_048_576)
                profileName = url.lastPathComponent
                localError = nil
            } catch { localError = error.localizedDescription }
        }
        .confirmationDialog(
            L10n.text("移除已保存的配对记录？"),
            isPresented: $removingPairing,
            titleVisibility: .visible
        ) {
            Button(L10n.text("移除配对记录"), role: .destructive) {
                do { try coordinator.removePairing(); localError = nil }
                catch { localError = error.localizedDescription }
            }
            Button(L10n.text("取消"), role: .cancel) {}
        } message: {
            Text(L10n.text("已建立的 RSD 会话会断开，需重新导入配对记录。"))
        }
        .confirmationDialog(
            L10n.text("移除已保存的辅助签名材料？"),
            isPresented: $removingSigning,
            titleVisibility: .visible
        ) {
            Button(L10n.text("移除签名材料"), role: .destructive) {
                do { try coordinator.removeSigning(); localError = nil }
                catch { localError = error.localizedDescription }
            }
            Button(L10n.text("取消"), role: .cancel) {}
        }
    }

    private var deviceSummary: some View {
        Section {
            LabeledContent(L10n.text("配对记录"), value: pairingText)
            LabeledContent(L10n.text("外部隧道"), value: tunnelText)
            LabeledContent(L10n.text("RSD 会话"), value: coordinator.connectionState.title)
        } footer: {
            Text(L10n.text("此阶段只管理设备基础设施，不执行 FairPlay 解密，也不改动现有下载和凭据流程。"))
        }
    }

    private var pairingText: String {
        guard let summary = coordinator.pairing else { return L10n.text("未导入") }
        switch summary.kind {
        case .merged: return L10n.text("已导入 iLoader 合并记录")
        case .remotePairing: return L10n.text("已导入 RPPairing")
        case .lockdown: return L10n.text("仅有 lockdown 字段")
        }
    }

    private var tunnelText: String {
        guard let endpoint = coordinator.tunnelEndpoint else { return L10n.text("未找到") }
        return "\(endpoint.ipv4):\(endpoint.port)"
    }

    private var pairingSection: some View {
        Section {
            Button(L10n.text("导入或替换 iLoader 配对记录"), systemImage: "doc.badge.plus") {
                importingPairing = true
            }.disabled(coordinator.isBusy)
            if let summary = coordinator.pairing {
                LabeledContent(L10n.text("格式"), value: summary.kind.rawValue)
                LabeledContent(L10n.text("RPPairing 密钥"), value: summary.hasRemotePairingKeys ? L10n.text("完整") : L10n.text("缺少"))
                LabeledContent(L10n.text("Lockdown 字段"), value: summary.hasLockdownKeys ? L10n.text("存在") : L10n.text("不存在"))
                if let identifier = summary.identifier {
                    LabeledContent(L10n.text("主机标识"), value: identifier)
                }
                if let udid = summary.deviceUDID {
                    LabeledContent(L10n.text("设备 UDID"), value: udid)
                }
                Button(L10n.text("移除配对记录"), systemImage: "trash", role: .destructive) {
                    removingPairing = true
                }.disabled(coordinator.isBusy)
            }
        } header: {
            Text(L10n.text("1 · 配对记录"))
        } footer: {
            Text(L10n.text("支持 iLoader 生成的合并 lockdown/RPPairing plist 与独立 RPPairing。配对敏感字段保存在 Keychain，不写入日志。"))
        }
    }

    private var signingSection: some View {
        Section {
            Button(L10n.text("选择开发证书 .p12"), systemImage: "key.horizontal") { importingP12 = true }
                .disabled(coordinator.isBusy)
            if let p12Name { Text(p12Name).font(.footnote).foregroundStyle(.secondary) }
            SecureField(L10n.text(".p12 密码"), text: $p12Password)
            Button(L10n.text("选择开发描述文件"), systemImage: "checkmark.seal") { importingProfile = true }
                .disabled(coordinator.isBusy)
            if let profileName { Text(profileName).font(.footnote).foregroundStyle(.secondary) }
            TextField(L10n.text("通配符配置的辅助 Bundle ID（可选）"), text: $bundleIDPreference)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            Button(L10n.text("保存并校验签名材料"), systemImage: "square.and.arrow.down") {
                saveSigning()
            }
            .disabled(coordinator.isBusy || p12Data == nil || profileData == nil)
            if let signing = coordinator.signing {
                LabeledContent(L10n.text("配置名称"), value: signing.profileName)
                LabeledContent(L10n.text("团队"), value: signing.teamIdentifier)
                LabeledContent(L10n.text("辅助 Bundle ID"), value: signing.bundleIdentifier)
                LabeledContent(L10n.text("有效期"), value: signing.expirationDate.formatted(date: .abbreviated, time: .shortened))
                Button(L10n.text("移除签名材料"), systemImage: "trash", role: .destructive) {
                    removingSigning = true
                }.disabled(coordinator.isBusy)
            }
        } header: {
            Text(L10n.text("2 · 辅助应用开发签名"))
        } footer: {
            Text(L10n.text("只需开发证书、描述文件与密码，不需要 FairPlay 凭据。要求 get-task-allow；通配符配置才采用自定义 Bundle ID。"))
        }
    }

    private var tunnelSection: some View {
        Section {
            TextField(L10n.text("RemotePairing 端口（可选）"), text: $manualPort)
                .keyboardType(.numberPad)
            Button(L10n.text("检测外部隧道"), systemImage: "antenna.radiowaves.left.and.right") {
                coordinator.manualPort = UInt16(manualPort.trimmingCharacters(in: .whitespacesAndNewlines))
                Task { await coordinator.checkTunnel() }
            }.disabled(coordinator.isBusy)
            if let endpoint = coordinator.tunnelEndpoint {
                LabeledContent(L10n.text("端点"), value: "\(endpoint.ipv4):\(endpoint.port)")
                LabeledContent(L10n.text("发现方式"), value: endpoint.source.rawValue)
            }
        } header: {
            Text(L10n.text("3 · 外部本地隧道"))
        } footer: {
            Text(L10n.text("先手动启动已有本地隧道应用（例如 TunnelBox、LocalDevVPN 或本地 WireGuard）。本阶段不创建 Network Extension。默认尝试回环 Bonjour 的 _remotepairing._tcp，再尝试 49152。"))
        }
    }

    private var connectionSection: some View {
        Section {
            LabeledContent(L10n.text("状态"), value: coordinator.connectionState.title)
            Button(L10n.text("连接并读取 RSD 诊断"), systemImage: "link") {
                localError = nil
                Task { await coordinator.connect() }
            }.disabled(coordinator.isBusy)
            Button(L10n.text("断开 RSD"), systemImage: "xmark.circle") {
                coordinator.disconnect()
            }
            .disabled(coordinator.isBusy || coordinator.connectionState == .disconnected)
            if let info = coordinator.diagnostics {
                LabeledContent(L10n.text("协议版本"), value: String(info.protocolVersion))
                LabeledContent(L10n.text("隧道 MTU"), value: String(info.tunnelMtu))
                LabeledContent(L10n.text("RSD 端口"), value: String(info.rsdPort))
                LabeledContent(L10n.text("UUID"), value: info.uuid)
                DisclosureGroup(L10n.format("RSD 服务（{0}）", [String(info.services.count)])) {
                    ForEach(info.services) { service in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(service.name).font(.caption.monospaced())
                            Text("\(service.port) · \(service.entitlement)")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
        } header: {
            Text(L10n.text("4 · 配对会话与 RSD"))
        } footer: {
            Text(L10n.text("隧道可达不等于配对有效，配对有效也不等于 FairPlay 授权。连接或服务失败时可重新检测并连接。"))
        }
    }

    private var helperSection: some View {
        Section {
            Button(L10n.text("安装、运行并回收辅助应用"), systemImage: "shippingbox") {
                localError = nil
                Task { await coordinator.runHelperProbe() }
            }.disabled(coordinator.isBusy)
        } header: {
            Text(L10n.text("5 · 辅助应用生命周期"))
        } footer: {
            Text(L10n.text("使用内置未签名模板，写入本次请求、应用开发描述文件、重签、安装、启动、通过 HouseArrest/AFC 回收结果、校验 SHA-256 并卸载。"))
        }
    }

    private func resultSection(_ report: SDHelperRunReport) -> some View {
        Section {
            LabeledContent(L10n.text("结果"), value: report.manifest.status == SDHelperManifest.successStatus ? L10n.text("已校验") : report.manifest.status)
            LabeledContent(L10n.text("辅助应用"), value: report.helperBundleID)
            LabeledContent(L10n.text("启动 PID"), value: String(report.launchedPID))
            LabeledContent(L10n.text("启动方式"), value: report.launchMethod)
            LabeledContent(L10n.text("观察到进程"), value: report.processObserved ? L10n.text("是") : L10n.text("未确认"))
            LabeledContent(L10n.text("辅助应用已卸载"), value: report.helperRemoved ? L10n.text("是") : L10n.text("否"))
            LabeledContent(L10n.text("任务 ID"), value: report.id)
            ForEach(report.files, id: \.name) { file in
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text(file.name).font(.footnote.monospaced())
                        Spacer()
                        ShareLink(item: file.url) { Image(systemName: "square.and.arrow.up") }
                    }
                    Text("\(file.size) B · \(file.sha256)")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
            }
            if let metadata = report.manifest.metadata {
                ForEach(metadata.keys.sorted(), id: \.self) { key in
                    LabeledContent(key, value: metadata[key] ?? "")
                }
            }
        } header: {
            Text(L10n.text("6 · 已验证的回传结果"))
        } footer: {
            Text(L10n.text("清单中的每个文件均由父应用重新计算大小和 SHA-256，并在暂存目录完成后原子移动。结果目录保留在 Application Support。"))
        }
    }

    private func saveSigning() {
        guard let p12Data, let profileData else { return }
        do {
            try coordinator.saveSigning(
                p12Data: p12Data,
                password: p12Password,
                profileData: profileData,
                bundleIDPreference: bundleIDPreference
            )
            p12Password = ""
            self.p12Data = nil
            self.profileData = nil
            localError = nil
        } catch { localError = error.localizedDescription }
    }

    private func readImported(_ url: URL, maximum: Int) throws -> Data {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let values = try url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
        guard values.isRegularFile == true, (values.fileSize ?? Int.max) <= maximum else {
            throw SDImportError.invalidFile
        }
        return try Data(contentsOf: url)
    }
}

enum SDImportError: LocalizedError {
    case invalidFile
    var errorDescription: String? { "The selected file is not a supported regular file." }
}


/// Compact two-option selector shown in the existing acquisition screen and
/// backed by the same persistent default used when a new job is created.
struct SDProcessingMethodChooser: View {
    @Binding var selection: ProcessingMethod
    let deviceAvailable: Bool

    var body: some View {
        VStack(spacing: 0) {
            row(.credentials, icon: "key", title: L10n.text("FairPlay 凭据"),
                subtitle: L10n.text("使用从其他设备导入的 FairPlay 凭据。"))
            Divider().padding(.leading, 36)
            row(.thisIPhone, icon: "iphone", title: L10n.text("此 iPhone"),
                subtitle: L10n.text("使用已配对 iPhone 的连接进行本机 FairPlay 处理。"))
        }
    }

    private func row(_ method: ProcessingMethod, icon: String, title: String, subtitle: String) -> some View {
        Button {
            selection = method
        } label: {
            HStack(spacing: 12) {
                Image(systemName: icon)
                    .font(.body.weight(.medium))
                    .foregroundStyle(selection == method ? Color.accentColor : Color.secondary)
                    .frame(width: 24)
                VStack(alignment: .leading, spacing: 3) {
                    Text(title).font(.body.weight(.medium)).foregroundStyle(.primary)
                    Text(subtitle).font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 8)
                Image(systemName: selection == method ? "checkmark.circle.fill" : "circle")
                    .foregroundStyle(selection == method ? Color.accentColor : Color.secondary.opacity(0.5))
            }
            .padding(.vertical, 10)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(!deviceAvailable || (method == .thisIPhone && !deviceAvailable))
        .opacity(deviceAvailable ? 1 : 0.55)
    }
}
