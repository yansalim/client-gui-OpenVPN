import ConectorVPNCore
import SwiftUI
import UniformTypeIdentifiers

struct ContentView: View {
    @Bindable var model: AppModel
    @Environment(\.openWindow) private var openWindow

    @State private var isDropTargeted = false
    @State private var showPassword = false
    @State private var showFileImporter = false
    @FocusState private var focusedField: Field?

    private enum Field { case username, password }

    private static let ovpnTypes: [UTType] = {
        let types = [UTType(filenameExtension: "ovpn"), UTType(filenameExtension: "conf")]
            .compactMap { $0 }
        return types.isEmpty ? [.item] : types
    }()

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                if let toast = model.toast {
                    toastBanner(toast)
                }
                dropZone
                credentialsForm
                actionButton
                statusArea
                logSection
            }
            .padding(20)
        }
        .frame(minWidth: 380, idealWidth: 420, minHeight: 580)
        .fileImporter(
            isPresented: $showFileImporter, allowedContentTypes: Self.ovpnTypes,
            onCompletion: handleFileImport
        )
        .onChange(of: model.modal) { _, newValue in
            switch newValue {
            case .none: break
            case .twoFactor: openWindow(id: "twofactor")
            case .passphrase: openWindow(id: "passphrase")
            case .genericCredentials: openWindow(id: "genericCredentials")
            }
        }
    }

    // MARK: - Seções

    private var dropZone: some View {
        Button {
            showFileImporter = true
        } label: {
            VStack(spacing: 6) {
                Image(systemName: model.profileInfo == nil ? "folder" : "lock.shield")
                    .font(.system(size: 32))
                    .foregroundStyle(model.profileInfo == nil ? .secondary : Color.accentColor)
                Text(model.profileInfo?.name ?? "Arraste o arquivo .ovpn aqui")
                    .font(.headline)
                    .multilineTextAlignment(.center)
                Text(dropZoneSubtitle)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            .frame(maxWidth: .infinity)
            .padding(20)
        }
        .buttonStyle(.plain)
        .background {
            RoundedRectangle(cornerRadius: 12)
                .strokeBorder(
                    style: StrokeStyle(lineWidth: 2, dash: [6])
                )
                .foregroundStyle(isDropTargeted ? Color.accentColor : Color.secondary.opacity(0.35))
        }
        .background(isDropTargeted ? Color.accentColor.opacity(0.08) : Color.clear)
        .onDrop(of: [.fileURL], isTargeted: $isDropTargeted, perform: handleDrop)
        .disabled(model.sessionActive)
    }

    private var dropZoneSubtitle: String {
        guard let info = model.profileInfo else { return "ou clique para escolher" }
        return info.remoteHost.isEmpty ? info.path : "Servidor: \(info.remoteHost)"
    }

    private var credentialsForm: some View {
        VStack(spacing: 10) {
            TextField("Usuário", text: $model.username)
                .textFieldStyle(.roundedBorder)
                .focused($focusedField, equals: .username)
                .onSubmit { focusedField = .password }

            ZStack(alignment: .trailing) {
                Group {
                    if showPassword {
                        TextField("Senha", text: $model.password)
                    } else {
                        SecureField("Senha", text: $model.password)
                    }
                }
                .textFieldStyle(.roundedBorder)
                .focused($focusedField, equals: .password)
                .onSubmit { model.actionTapped() }

                Button {
                    showPassword.toggle()
                } label: {
                    Image(systemName: showPassword ? "eye.slash" : "eye")
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .padding(.trailing, 6)
            }

            Toggle("Lembrar credenciais", isOn: $model.rememberPassword)
                .toggleStyle(.checkbox)
        }
        .disabled(model.sessionActive)
    }

    private var actionButton: some View {
        Button(action: model.actionTapped) {
            Text(model.actionLabel)
                .frame(maxWidth: .infinity)
        }
        .buttonStyle(.borderedProminent)
        .tint(model.sessionActive ? .red : .accentColor)
        .controlSize(.large)
    }

    private var statusArea: some View {
        HStack(spacing: 12) {
            if model.isBusy {
                ProgressView()
                    .controlSize(.small)
                    .frame(width: 26, height: 26)
            } else {
                Image(systemName: statusIconName)
                    .font(.system(size: 22))
                    .foregroundStyle(statusIconColor)
                    .frame(width: 26, height: 26)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(model.statusTitle).font(.headline)
                if !model.statusDisplayDetail.isEmpty {
                    Text(model.statusDisplayDetail)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                if !model.trafficText.isEmpty {
                    Text(model.trafficText)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            Spacer()
        }
    }

    private var statusIconName: String {
        switch model.connectionState {
        case .connected: return "lock.shield.fill"
        case .failed: return "exclamationmark.triangle.fill"
        default: return "network.slash"
        }
    }

    private var statusIconColor: Color {
        switch model.connectionState {
        case .connected: return .green
        case .failed: return .red
        default: return .secondary
        }
    }

    private var logSection: some View {
        DisclosureGroup("Registros") {
            ScrollView {
                Text(model.logLines.joined(separator: "\n"))
                    .font(.system(.caption, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
                    .padding(6)
            }
            .frame(height: 160)
            .background(Color.secondary.opacity(0.06), in: RoundedRectangle(cornerRadius: 6))
        }
    }

    private func toastBanner(_ message: String) -> some View {
        Text(message)
            .font(.callout)
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 8))
            .onTapGesture { model.toast = nil }
            .task(id: message) {
                try? await Task.sleep(for: .seconds(5))
                if model.toast == message { model.toast = nil }
            }
    }

    // MARK: - Importação de arquivo

    private func handleDrop(providers: [NSItemProvider]) -> Bool {
        guard let provider = providers.first(where: { $0.canLoadObject(ofClass: URL.self) }) else {
            return false
        }
        _ = provider.loadObject(ofClass: URL.self) { url, _ in
            guard let url else { return }
            Task { @MainActor in
                model.importSelectedProfile(at: url.path)
            }
        }
        return true
    }

    private func handleFileImport(_ result: Result<URL, Error>) {
        switch result {
        case .success(let url):
            model.importSelectedProfile(at: url.path)
        case .failure(let error):
            model.toast = "Não foi possível escolher o arquivo: \(error.localizedDescription)"
        }
    }
}
