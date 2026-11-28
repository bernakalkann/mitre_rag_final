import AppKit
import CryptoKit
import SwiftUI

struct FileFingerprint: Equatable {
    private let digest: SHA256.Digest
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
    }
}

private struct Change: Encodable {
    let id = UUID()
    let filename: String
}

private struct Report: Encodable {
    let change: Change?
}

private struct PairRequest: Encodable {
    let code: String
}

private struct PairResponse: Decodable {
    let token: String
}

private enum PanelError: Error {
    case invalidToken
    case unavailable
}

@MainActor
private final class Watcher: ObservableObject {
    @Published var code = ""
    @Published private(set) var filename = ""
    @Published private(set) var status = "Bir ayar dosyası seç ve web panelinden eşleştirme kodu al."
    @Published private(set) var running = false
    @Published private(set) var pairing = false

    private var file: URL?
    private var lastFingerprint: FileFingerprint?
    private var task: Task<Void, Never>?
    private let baseURL = URL(string: "http://127.0.0.1:8503/api/live-evidence/")!
    private let session: URLSession

    init() {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 4
        config.timeoutIntervalForResource = 5
        session = URLSession(configuration: config)
    }

    func chooseFile() {
        let picker = NSOpenPanel()
        picker.canChooseFiles = true
        picker.canChooseDirectories = false
        picker.allowsMultipleSelection = false
        picker.prompt = "İzlemek için seç"
        guard picker.runModal() == .OK, let selected = picker.url else { return }
        file = selected.resolvingSymlinksInPath()
        filename = file?.lastPathComponent ?? ""
        status = "Dosya seçildi. Eşleştirme kodunu yapıştır."
    }

    func start() {
        let pairingCode = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let file, !pairingCode.isEmpty, task == nil else { return }
        do {
            lastFingerprint = try FileFingerprint(file)
        } catch {
            status = "Dosya okunamadı. En fazla 4 MB boyutunda bir dosya seç."
            return
        }

        pairing = true
        status = "Web paneline bağlanılıyor…"
        task = Task {
            defer {
                running = false
                pairing = false
                task = nil
            }
            let token: String
            do {
                let data = try await post("pair", PairRequest(code: pairingCode))
                token = try JSONDecoder().decode(PairResponse.self, from: data).token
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
            await monitor(file, token: token)
        }
    }

    func stop() {
        task?.cancel()
    }

    private func monitor(_ file: URL, token: String) async {
        var pending: Change?
        var nextHeartbeat = ContinuousClock.now
        while !Task.isCancelled {
            var readable = true
            do {
                if pending == nil {
                    let fingerprint = try FileFingerprint(file)
                    if fingerprint != lastFingerprint {
                        pending = Change(filename: filename)
                        lastFingerprint = fingerprint
                    }
                }
            } catch {
                readable = false
            }

            if pending != nil || ContinuousClock.now >= nextHeartbeat {
                do {
                    _ = try await post("report", Report(change: pending), token: token)
                    pending = nil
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
            status = readable ? "Bağlı. Ayar dosyası izleniyor." : "Dosya şu anda okunamıyor. Tekrar denenecek."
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
            HStack {
                Button("Ayar dosyası seç", action: watcher.chooseFile)
                    .disabled(watcher.running || watcher.pairing)
                Text(watcher.filename).lineLimit(1).truncationMode(.middle)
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
                        .disabled(watcher.filename.isEmpty || watcher.code.isEmpty || watcher.pairing)
                }
            }
            Text(watcher.status).foregroundStyle(.secondary)
        }
        .padding(24)
        .frame(width: 425)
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
