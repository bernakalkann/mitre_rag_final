import AppKit
import CryptoKit
import SwiftUI

private struct DemoSettings: Codable, Equatable {
    let tema: String
    let auditEnabled: Bool

    enum CodingKeys: String, CodingKey {
        case tema
        case auditEnabled = "audit_enabled"
    }
}

private struct DemoTransition: Encodable {
    let before: DemoSettings
    let after: DemoSettings
}

private struct FileSnapshot {
    let digest: SHA256.Digest
    let settings: DemoSettings?
    private static let limit = 4 * 1024 * 1024

    init(_ url: URL) throws {
        let values = try url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
        guard values.isRegularFile == true, values.isSymbolicLink != true else {
            throw CocoaError(.fileReadUnsupportedScheme)
        }
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        let data = try handle.read(upToCount: Self.limit + 1) ?? Data()
        guard data.count <= Self.limit else { throw CocoaError(.fileReadTooLarge) }
        digest = SHA256.hash(data: data)
        let parsed = url.pathExtension.lowercased() == "json"
            ? try? JSONDecoder().decode(DemoSettings.self, from: data) : nil
        settings = parsed.flatMap { ["açık", "koyu"].contains($0.tema) ? $0 : nil }
    }
}

private struct WatchedFile: Encodable, Equatable {
    let id: UUID
    let filename: String
}

private struct WatchTarget: Identifiable {
    let id = UUID()
    let url: URL
    var snapshot: FileSnapshot

    var reportedFile: WatchedFile { WatchedFile(id: id, filename: url.lastPathComponent) }
}

private struct Change: Encodable {
    let id = UUID()
    let filename: String
    let fileID: UUID
    let demoSettings: DemoTransition?

    enum CodingKeys: String, CodingKey {
        case id, filename
        case fileID = "file_id"
        case demoSettings = "demo_settings"
    }
}

private struct Report: Encodable {
    let changes: [Change]
    let watchedFiles: [WatchedFile]

    enum CodingKeys: String, CodingKey {
        case changes
        case watchedFiles = "watched_files"
    }
}

private struct PairRequest: Encodable {
    let code: String
}

private struct PairResponse: Decodable {
    let token: String
    let demoComparison: Bool?
    let multiFile: Bool?

    enum CodingKeys: String, CodingKey {
        case token
        case demoComparison = "demo_comparison"
        case multiFile = "multi_file"
    }
}

private enum PanelError: Error {
    case invalidToken
    case unavailable
}

@MainActor
private final class Watcher: ObservableObject {
    @Published var code = ""
    @Published private(set) var targets: [WatchTarget] = []
    @Published private(set) var status = "Bir ayar dosyası seç ve web panelinden eşleştirme kodu al."
    @Published private(set) var running = false
    @Published private(set) var pairing = false

    private var task: Task<Void, Never>?
    private let baseURL = URL(string: "http://127.0.0.1:8503/api/live-evidence/")!
    private let session: URLSession

    init() {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 4
        config.timeoutIntervalForResource = 5
        session = URLSession(configuration: config)
    }

    func chooseFiles() {
        guard !pairing else { return }
        NSApp.activate(ignoringOtherApps: true)
        let picker = NSOpenPanel()
        picker.canChooseFiles = true
        picker.canChooseDirectories = false
        picker.allowsMultipleSelection = true
        picker.prompt = "İzlemeye ekle"
        guard picker.runModal() == .OK else { return }
        var skipped = 0
        for selected in picker.urls {
            let url = selected.resolvingSymlinksInPath()
            if targets.contains(where: { $0.url == url }) { continue }
            let name = url.lastPathComponent
            guard targets.count < 20, name.unicodeScalars.count <= 255, !name.contains("\\"),
                  name.rangeOfCharacter(from: .controlCharacters) == nil,
                  let snapshot = try? FileSnapshot(url) else {
                skipped += 1
                continue
            }
            targets.append(WatchTarget(url: url, snapshot: snapshot))
        }
        if skipped > 0 {
            status = "\(skipped) dosya eklenemedi. En fazla 20 dosya ve dosya başına 4 MB izlenebilir."
        } else if !running {
            status = "\(targets.count) dosya seçildi. Web panelinden eşleştirme kodu al."
        }
    }

    func removeFile(id: UUID) {
        targets.removeAll { $0.id == id }
    }

    func start() {
        let pairingCode = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !targets.isEmpty, !pairingCode.isEmpty, task == nil else { return }
        for index in targets.indices {
            if let baseline = try? FileSnapshot(targets[index].url) {
                targets[index].snapshot = baseline
            }
        }

        pairing = true
        status = "Web paneline bağlanılıyor…"
        task = Task {
            defer {
                running = false
                pairing = false
                task = nil
            }
            let paired: PairResponse
            do {
                let data = try await post("pair", PairRequest(code: pairingCode))
                paired = try JSONDecoder().decode(PairResponse.self, from: data)
                guard paired.multiFile == true else {
                    status = "Çoklu dosya izlemek için web panelini yeniden başlat ve yeni kod al."
                    return
                }
            } catch PanelError.invalidToken {
                status = "Kod geçersiz veya süresi doldu. Panelden yeni bir kod al."
                return
            } catch {
                status = "Web paneline bağlanılamadı. Paneli 8503 portunda aç."
                return
            }

            code = ""
            pairing = false
            running = true
            await monitor(connection: paired)
        }
    }

    func stop() {
        task?.cancel()
    }

    private func monitor(connection: PairResponse) async {
        var pending: [Change] = []
        var lastReported: [WatchedFile] = []
        var nextHeartbeat = ContinuousClock.now
        while !Task.isCancelled {
            let files = targets.map(\.reportedFile)
            let watchedIDs = Set(files.map(\.id))
            pending.removeAll { !watchedIDs.contains($0.fileID) }
            let awaiting = Set(pending.map(\.fileID))
            var unreadable = 0

            for index in targets.indices where !awaiting.contains(targets[index].id) {
                let target = targets[index]
                guard let snapshot = try? FileSnapshot(target.url) else {
                    unreadable += 1
                    continue
                }
                guard snapshot.digest != target.snapshot.digest else { continue }
                var transition: DemoTransition?
                if connection.demoComparison == true,
                   let before = target.snapshot.settings, let after = snapshot.settings, before != after {
                    transition = DemoTransition(before: before, after: after)
                }
                pending.append(Change(filename: target.url.lastPathComponent, fileID: target.id,
                                      demoSettings: transition))
                targets[index].snapshot = snapshot
            }

            if !pending.isEmpty || files != lastReported || ContinuousClock.now >= nextHeartbeat {
                do {
                    _ = try await post("report", Report(changes: pending, watchedFiles: files),
                                       token: connection.token)
                    pending.removeAll()
                    lastReported = files
                    nextHeartbeat = .now.advanced(by: .seconds(3))
                } catch PanelError.invalidToken {
                    status = "Bağlantı sona erdi. Panelden yeni eşleştirme kodu al."
                    return
                } catch {
                    if !Task.isCancelled {
                        status = "Panel bekleniyor. Bağlantı otomatik tekrar denenecek."
                        try? await Task.sleep(for: .seconds(1))
                    }
                    continue
                }
            }
            status = unreadable == 0 ? "Bağlı · \(files.count) dosya izleniyor."
                                    : "Bağlı · \(unreadable) dosya şu anda okunamıyor."
            try? await Task.sleep(for: .seconds(1))
        }
        status = "İzleme durduruldu. Devam etmek için panelden yeni kod al."
    }

    private func post<T: Encodable>(_ endpoint: String, _ body: T, token: String? = nil) async throws -> Data {
        var request = URLRequest(url: baseURL.appendingPathComponent(endpoint))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let token { request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        request.httpBody = try JSONEncoder().encode(body)
        let (data, response) = try await session.data(for: request)
        guard let response = response as? HTTPURLResponse else { throw PanelError.unavailable }
        if response.statusCode == 401 { throw PanelError.invalidToken }
        guard (200..<300).contains(response.statusCode) else { throw PanelError.unavailable }
        return data
    }
}

private struct WatcherView: View {
    @StateObject private var watcher = Watcher()

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("MITRE-RAG Canlı Kanıt").font(.title2.bold())
            Text("Seçtiğin dosya değiştiğinde yerel web paneline uyarı gönderir.")
                .foregroundStyle(.secondary)
            Button("Finder’dan dosya ekle", action: watcher.chooseFiles)
                .disabled(watcher.pairing)
            if !watcher.targets.isEmpty {
                ScrollView {
                    VStack(alignment: .leading, spacing: 8) {
                        ForEach(watcher.targets) { target in
                            HStack {
                                Label(target.url.lastPathComponent, systemImage: "doc")
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                Spacer()
                                Button("Kaldır") { watcher.removeFile(id: target.id) }
                                    .disabled(watcher.pairing)
                            }
                        }
                    }
                }
                .frame(height: min(CGFloat(watcher.targets.count * 29), 145))
            }
            SecureField("Web panelindeki eşleştirme kodu", text: $watcher.code)
                .disabled(watcher.running || watcher.pairing)
            HStack {
                Button("Paneli aç") {
                    NSWorkspace.shared.open(URL(string: "http://127.0.0.1:8503/")!)
                }
                Spacer()
                if watcher.running {
                    Button("İzlemeyi durdur", action: watcher.stop)
                } else {
                    Button("Bağlan ve izle", action: watcher.start)
                        .buttonStyle(.borderedProminent)
                        .disabled(watcher.targets.isEmpty || watcher.code.isEmpty || watcher.pairing)
                }
            }
            Text(watcher.status).foregroundStyle(.secondary)
        }
        .padding(24)
        .frame(width: 485)
        .onOpenURL { url in
            if url.scheme == "mitrerag" && url.host == "add-files" { watcher.chooseFiles() }
        }
    }
}

@main
struct LiveEvidenceApp: App {
    var body: some Scene {
        Window("MITRE-RAG Canlı Kanıt", id: "live-evidence") {
            WatcherView()
        }
        .windowResizability(.contentSize)
    }
}
