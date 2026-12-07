import AppKit
import CoreServices
import CryptoKit
import SwiftUI
import UniformTypeIdentifiers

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

private struct WatchedApp: Identifiable {
    static let maximumSelections = 100
    private static let defaultIDs = [
        "com.microsoft.VSCode", "com.openai.chat", "com.openai.codex", "com.apple.Terminal",
        "com.apple.systempreferences", "com.apple.MobileSMS", "com.apple.Photos", "com.apple.Safari",
        "com.google.Chrome", "org.mozilla.firefox", "com.microsoft.edgemac", "com.google.android.studio",
        "com.google.antigravity-ide", "com.docker.docker", "com.postmanlabs.mac", "org.jkiss.dbeaver.core.product",
        "net.whatsapp.WhatsApp", "com.spotify.client", "com.apple.ActivityMonitor", "com.apple.Console",
        "com.apple.DiskUtility", "com.apple.SystemProfiler", "com.apple.calculator", "com.apple.Notes",
        "com.apple.reminders", "com.apple.iCal", "com.apple.mail", "com.apple.Maps", "com.apple.Preview",
        "com.apple.FaceTime", "com.apple.AddressBook", "com.apple.shortcuts", "com.apple.TextEdit",
        "com.apple.AppStore", "com.apple.QuickTimePlayerX", "com.apple.Music", "com.apple.podcasts",
        "com.apple.iWork.Pages", "com.apple.iWork.Numbers", "com.apple.iWork.Keynote", "com.apple.freeform",
        "com.apple.weather", "com.apple.clock", "com.apple.VoiceMemos", "com.apple.iMovieApp",
        "com.apple.garageband10",
    ]
    private static let displayNames = [
        "com.microsoft.VSCode": "VS Code",
        "com.openai.chat": "ChatGPT",
        "com.apple.MobileSMS": "Mesajlar",
        "com.apple.Photos": "Fotoğraflar",
        "com.apple.systempreferences": "Sistem Ayarları",
        "com.apple.ActivityMonitor": "Etkinlik Monitörü",
        "com.apple.Console": "Konsol",
        "com.apple.DiskUtility": "Disk İzlencesi",
        "com.apple.calculator": "Hesap Makinesi",
        "com.apple.Notes": "Notlar",
        "com.apple.reminders": "Anımsatıcılar",
        "com.apple.iCal": "Takvim",
        "com.apple.Maps": "Harita",
        "com.apple.Preview": "Önizleme",
        "com.apple.shortcuts": "Kestirmeler",
    ]

    let id: String
    let name: String
    let url: URL

    init?(_ url: URL) {
        guard let bundle = Bundle(url: url.resolvingSymlinksInPath()), let id = bundle.bundleIdentifier, id.utf8.count <= 255,
              id.range(of: "^[A-Za-z0-9][A-Za-z0-9._-]*$", options: .regularExpression) != nil,
              id != Bundle.main.bundleIdentifier,
              bundle.object(forInfoDictionaryKey: "LSUIElement") as? Bool != true,
              bundle.object(forInfoDictionaryKey: "LSBackgroundOnly") as? Bool != true else { return nil }
        let displayName = FileManager.default.displayName(atPath: url.path)
        let label = displayName.hasSuffix(".app") ? String(displayName.dropLast(4)) : displayName
        let excluded = CharacterSet.controlCharacters.union(.illegalCharacters)
        let printable = String(label.unicodeScalars.filter { !excluded.contains($0) })
        let clean = printable.trimmingCharacters(in: .whitespacesAndNewlines)
        let bounded = String(String.UnicodeScalarView(clean.unicodeScalars.prefix(100)))
        self.id = id
        self.name = Self.displayNames[id] ?? (bounded.isEmpty ? String(id.prefix(100)) : bounded)
        self.url = url
    }

    static func defaultSelection() -> [WatchedApp] {
        let apps = Dictionary(uniqueKeysWithValues: installed().map { ($0.id, $0) })
        return defaultIDs.compactMap { id in
            guard let app = apps[id] else { return nil }
            if id == "com.openai.codex" && (apps["com.openai.chat"] != nil || app.name != "ChatGPT") { return nil }
            return app
        }
    }

    static func installed() -> [WatchedApp] {
        let files = FileManager.default
        let directories = [files.homeDirectoryForCurrentUser.appendingPathComponent("Applications")] +
            ["/Applications", "/Applications/Utilities", "/System/Applications",
             "/System/Applications/Utilities", "/System/Cryptexes/App/System/Applications"]
            .map { URL(fileURLWithPath: $0, isDirectory: true) }
        var seen = Set<String>()
        return directories.flatMap { directory in
            (try? files.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil,
                                            options: [.skipsHiddenFiles])) ?? []
        }
        .filter { $0.pathExtension.caseInsensitiveCompare("app") == .orderedSame }
        .compactMap(WatchedApp.init)
        .filter { seen.insert($0.id).inserted }
        .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    @MainActor
    func icon() -> NSImage {
        if let bundle = Bundle(url: url.resolvingSymlinksInPath()),
           let iconFile = bundle.object(forInfoDictionaryKey: "CFBundleIconFile") as? String {
            let file = iconFile as NSString
            let ext = file.pathExtension
            if let iconURL = bundle.url(forResource: file.deletingPathExtension, withExtension: ext.isEmpty ? "icns" : ext),
               let image = NSImage(contentsOf: iconURL) {
                return image
            }
        }
        return NSWorkspace.shared.icon(forFile: url.path)
    }

    @MainActor
    func reportLabel() -> AppLabel {
        let image = icon()
        guard let bitmap = NSBitmapImageRep(
            bitmapDataPlanes: nil, pixelsWide: 80, pixelsHigh: 80, bitsPerSample: 8,
            samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
            bytesPerRow: 0, bitsPerPixel: 0
        ), let context = NSGraphicsContext(bitmapImageRep: bitmap) else {
            return AppLabel(bundleID: id, appName: name, iconPNG: nil)
        }
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = context
        context.imageInterpolation = .high
        let rect = NSRect(x: 0, y: 0, width: 80, height: 80)
        context.cgContext.clear(rect)
        image.draw(in: rect, from: .zero, operation: .sourceOver, fraction: 1)
        NSGraphicsContext.restoreGraphicsState()
        let png = bitmap.representation(using: .png, properties: [:])
        return AppLabel(bundleID: id, appName: name, iconPNG: png?.base64EncodedString())
    }
}

private struct AppLaunch: Encodable {
    let id = UUID()
    let bundleID: String
    let appName: String
    let observedAt: Date

    enum CodingKeys: String, CodingKey {
        case id
        case bundleID = "bundle_id"
        case appName = "app_name"
        case observedAt = "observed_at"
    }
}

private struct Report: Encodable {
    let changes: [Change]
    let watchedFiles: [WatchedFile]
    let watchedApps: [AppLabel]?
    let appLaunches: [AppLaunch]?
    let networkSpikes: [NetworkSpikeEvent]?
    let systemTelemetry: SystemTelemetryPayload?
    let securityScan: SecurityScan?

    enum CodingKeys: String, CodingKey {
        case changes
        case watchedFiles = "watched_files"
        case watchedApps = "watched_apps"
        case appLaunches = "app_launches"
        case networkSpikes = "network_spikes"
        case systemTelemetry = "system_telemetry"
        case securityScan = "security_scan"
    }
}

private struct AppLabel: Encodable {
    let bundleID: String
    let appName: String
    let iconPNG: String?

    enum CodingKeys: String, CodingKey {
        case bundleID = "bundle_id"
        case appName = "app_name"
        case iconPNG = "icon_png"
    }
}

private struct PairRequest: Encodable {
    let code: String
    let auditDeviceID: UUID?

    enum CodingKeys: String, CodingKey {
        case code
        case auditDeviceID = "audit_device_id"
    }
}

private struct PairResponse: Decodable {
    let token: String
    let demoComparison: Bool?
    let multiFile: Bool?
    let selectedAppLaunches: Bool?
    let maxWatchedApps: Int?
    let securityAudit: Bool?
    let networkSpikes: Bool?

    enum CodingKeys: String, CodingKey {
        case token
        case demoComparison = "demo_comparison"
        case multiFile = "multi_file"
        case selectedAppLaunches = "selected_app_launches"
        case maxWatchedApps = "max_watched_apps"
        case securityAudit = "security_audit"
        case networkSpikes = "network_spikes"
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
    @Published private(set) var status = "Web panelinden eşleştirme kodu al."
    @Published private(set) var watchedApps: [WatchedApp] = []
    @Published var auditEnabled = false
    @Published private(set) var running = false
    @Published private(set) var pairing = false

    private var task: Task<Void, Never>?
    private var pickingFiles = false
    private var pendingLaunches: [AppLaunch] = []
    private var pendingNetworkSpikes: [NetworkSpikeEvent] = []
    var telemetryProvider: (() -> SystemTelemetryPayload?)?
    private let appSelectionKey = "watchedApplicationPaths"
    private let baseURL = URL(string: "http://127.0.0.1:8503/api/live-evidence/")!
    private let session: URLSession

    init() {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 4
        config.timeoutIntervalForResource = 5
        session = URLSession(configuration: config)
        if let savedPaths = UserDefaults.standard.stringArray(forKey: appSelectionKey) {
            for path in savedPaths where watchedApps.count < WatchedApp.maximumSelections {
                guard let app = WatchedApp(URL(fileURLWithPath: path)),
                      !watchedApps.contains(where: { $0.id == app.id }) else { continue }
                watchedApps.append(app)
            }
        } else {
            watchedApps = WatchedApp.defaultSelection()
        }
    }

    func chooseFiles() {
        guard !pairing, !pickingFiles else { return }
        pickingFiles = true
        defer { pickingFiles = false }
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

    func chooseApps() {
        guard !running, !pairing else { return }
        let picker = NSOpenPanel()
        picker.allowedContentTypes = [.applicationBundle]
        picker.canChooseDirectories = false
        picker.allowsMultipleSelection = true
        picker.directoryURL = URL(fileURLWithPath: "/Applications", isDirectory: true)
        picker.prompt = "İzlemeye ekle"
        guard picker.runModal() == .OK else { return }
        addApps(picker.urls.compactMap(WatchedApp.init))
    }

    func addApp(_ app: WatchedApp) {
        addApps([app])
    }

    func addApps(_ apps: [WatchedApp]) {
        guard !running, !pairing else { return }
        var selected = Set(watchedApps.map(\.id))
        let remaining = WatchedApp.maximumSelections - watchedApps.count
        let additions = apps.filter { selected.insert($0.id).inserted }.prefix(remaining)
        watchedApps.append(contentsOf: additions)
        saveAppSelection()
    }

    func removeApp(id: String) {
        watchedApps.removeAll { $0.id == id }
        saveAppSelection()
    }

    private func saveAppSelection() {
        UserDefaults.standard.set(watchedApps.map { $0.url.path }, forKey: appSelectionKey)
    }

    func start() {
        let pairingCode = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard auditEnabled || !watchedApps.isEmpty || !targets.isEmpty, !pairingCode.isEmpty, task == nil else { return }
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
                let payload = PairRequest(code: pairingCode, auditDeviceID: auditEnabled ? SecurityAudit.deviceID : nil)
                let (data, _) = try await post("pair", payload)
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
            guard !targets.isEmpty || (!watchedApps.isEmpty && paired.selectedAppLaunches == true)
                || (auditEnabled && paired.securityAudit == true) else {
                status = "Seçtiğin izleme modu için web panelini yeni sürümle başlat."
                return
            }
            running = true
            await monitor(connection: paired)
        }
    }

    func stop() {
        task?.cancel()
    }

    func enqueueNetworkSpike(_ spike: NetworkSpikeEvent) {
        guard running, pendingNetworkSpikes.count < 50 else { return }
        pendingNetworkSpikes.append(spike)
    }

    private func monitor(connection: PairResponse) async {
        let workspace = NSWorkspace.shared.notificationCenter
        let appLimit = max(1, min(WatchedApp.maximumSelections, connection.maxWatchedApps ?? 20))
        let reportedApps = watchedApps.prefix(appLimit)
        let apps = Dictionary(uniqueKeysWithValues: reportedApps.map { ($0.id, $0.name) })
        let tracksApps = !apps.isEmpty && connection.selectedAppLaunches == true
        var appInventory: [AppLabel]? = tracksApps ? reportedApps.map { $0.reportLabel() } : []
        let auditsMac = auditEnabled && connection.securityAudit == true
        var auditJob: Task<Void, Never>?
        var pendingScan: SecurityScan?
        var requestedScan: UUID?
        var nextScan = ContinuousClock.now
        let observer = tracksApps ? workspace.addObserver(
            forName: NSWorkspace.didLaunchApplicationNotification, object: nil, queue: .main
        ) { [weak self] notification in
            guard let app = notification.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication,
                  let id = app.bundleIdentifier, let name = apps[id] else { return }
            let launch = AppLaunch(bundleID: id, appName: name, observedAt: app.launchDate ?? Date())
            MainActor.assumeIsolated {
                guard let self, self.pendingLaunches.count < 200 else { return }
                self.pendingLaunches.append(launch)
            }
        } : nil
        defer {
            if let observer { workspace.removeObserver(observer) }
            pendingLaunches.removeAll()
            pendingNetworkSpikes.removeAll()
            auditJob?.cancel()
        }
        var pending: [Change] = []
        var lastReported: [WatchedFile] = []
        var nextHeartbeat = ContinuousClock.now
        while !Task.isCancelled {
            if auditsMac && auditJob == nil && pendingScan == nil && (requestedScan != nil || .now >= nextScan) {
                let requestID = requestedScan
                auditJob = Task {
                    let scan = await Task.detached(priority: .utility) { SecurityAudit.collect(requestID: requestID) }.value
                    if !Task.isCancelled { pendingScan = scan }
                }
            }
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

            let launches = pendingLaunches
            let spikes = connection.networkSpikes == true ? pendingNetworkSpikes : []
            if connection.networkSpikes != true && !pendingNetworkSpikes.isEmpty {
                pendingNetworkSpikes.removeAll()
            }
            if !pending.isEmpty || !launches.isEmpty || !spikes.isEmpty || pendingScan != nil || files != lastReported || ContinuousClock.now >= nextHeartbeat {
                do {
                    let telemetry = connection.networkSpikes == true ? telemetryProvider?() : nil
                    let report = Report(changes: pending, watchedFiles: files, watchedApps: appInventory,
                                        appLaunches: launches.isEmpty ? nil : launches,
                                        networkSpikes: spikes.isEmpty ? nil : spikes,
                                        systemTelemetry: telemetry,
                                        securityScan: pendingScan)
                    let (_, response) = try await post("report", report, token: connection.token)
                    appInventory = nil
                    if auditsMac {
                        requestedScan = response.value(forHTTPHeaderField: "X-MITRE-Audit-Request").flatMap(UUID.init(uuidString:))
                        if report.securityScan != nil {
                            pendingScan = nil
                            auditJob = nil
                            nextScan = .now.advanced(by: .seconds(15))
                        }
                    }
                    pending.removeAll()
                    pendingLaunches.removeFirst(launches.count)
                    pendingNetworkSpikes.removeFirst(spikes.count)
                    lastReported = files
                    nextHeartbeat = .now.advanced(by: .seconds(connection.networkSpikes == true ? 2 : 3))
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
            let fileStatus = unreadable == 0 ? "Bağlı · \(files.count) dosya izleniyor."
                                            : "Bağlı · \(unreadable) dosya şu anda okunamıyor."
            let appStatus = tracksApps ? " \(apps.count) uygulamanın açılışı izleniyor."
                : apps.isEmpty ? "" : " Uygulama takibi için paneli güncelle."
            let limitStatus = tracksApps && watchedApps.count > apps.count
                ? " Kalan uygulamalar için paneli güncelle." : ""
            let auditStatus = auditsMac ? " Güvenlik denetimi etkin." : auditEnabled ? " Güvenlik denetimi için paneli güncelle." : ""
            status = fileStatus + appStatus + limitStatus + auditStatus
            try? await Task.sleep(for: .seconds(1))
        }
        status = "İzleme durduruldu. Devam etmek için panelden yeni kod al."
    }

    private func post<T: Encodable>(_ endpoint: String, _ body: T, token: String? = nil) async throws -> (Data, HTTPURLResponse) {
        var request = URLRequest(url: baseURL.appendingPathComponent(endpoint))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let token { request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .custom { date, encoder in
            let dates = ISO8601DateFormatter()
            dates.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            var value = encoder.singleValueContainer()
            try value.encode(dates.string(from: date))
        }
        request.httpBody = try encoder.encode(body)
        let (data, response) = try await session.data(for: request)
        guard let response = response as? HTTPURLResponse else { throw PanelError.unavailable }
        if response.statusCode == 401 { throw PanelError.invalidToken }
        guard (200..<300).contains(response.statusCode) else { throw PanelError.unavailable }
        return (data, response)
    }
}

@MainActor
private final class LiveEvidenceDelegate: NSObject, NSApplicationDelegate {
    let watcher = Watcher()
    let metrics = SystemMetricsMonitor()
    private var pickerRequested = false
    private var launched = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        LSRegisterURL(Bundle.main.bundleURL as CFURL, true)
        watcher.telemetryProvider = { [weak metrics] in
            metrics?.snapshot.telemetryPayload
        }
        metrics.onNetworkSpike = { [weak watcher] spike in
            watcher?.enqueueNetworkSpike(spike)
        }
        launched = true
        showRequestedPicker()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        urls.forEach(openLink)
    }

    func openLink(_ url: URL) {
        guard url == URL(string: "mitrerag://add-files") else { return }
        pickerRequested = true
        showRequestedPicker()
    }

    private func showRequestedPicker() {
        guard launched, pickerRequested else { return }
        DispatchQueue.main.async {
            guard self.pickerRequested else { return }
            self.pickerRequested = false
            self.watcher.chooseFiles()
        }
    }
}

private struct AppSelectionView: View {
    @ObservedObject var watcher: Watcher
    @Environment(\.dismiss) private var dismiss
    @State private var installed: [WatchedApp] = []
    @State private var query = ""

    private var visibleApps: [WatchedApp] {
        let search = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let selected = Set(watcher.watchedApps.map(\.id))
        let apps = watcher.watchedApps + installed.filter { !selected.contains($0.id) }
        return apps.filter { search.isEmpty || $0.name.localizedStandardContains(search) || $0.id.localizedStandardContains(search) }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("İzlenecek uygulamalar").font(.title2.bold())
            TextField("Uygulama ara", text: $query)
                .textFieldStyle(.roundedBorder)
                .accessibilityLabel("Uygulama ara")
            HStack {
                Button("Kurulu uygulamaları ekle") { watcher.addApps(installed) }
                    .disabled(watcher.watchedApps.count >= WatchedApp.maximumSelections
                              || installed.allSatisfy { app in watcher.watchedApps.contains { $0.id == app.id } })
                Spacer()
                Text("\(watcher.watchedApps.count) / \(WatchedApp.maximumSelections) uygulama seçildi")
                    .foregroundStyle(.secondary)
            }
            ScrollView {
                if visibleApps.isEmpty {
                    Text("Uygulama bulunamadı.").foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, minHeight: 80)
                }
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 100), spacing: 8)], spacing: 8) {
                    ForEach(visibleApps) { app in
                        let selected = watcher.watchedApps.contains { $0.id == app.id }
                        Button {
                            if selected { watcher.removeApp(id: app.id) }
                            else { watcher.addApp(app) }
                        } label: {
                            VStack(spacing: 6) {
                                Image(nsImage: app.icon())
                                    .resizable().interpolation(.high).aspectRatio(contentMode: .fit)
                                    .frame(width: 40, height: 40)
                                Text(app.name).font(.caption).lineLimit(2)
                                    .multilineTextAlignment(.center)
                            }
                            .frame(maxWidth: .infinity, minHeight: 76)
                            .padding(5)
                            .background(selected ? Color.accentColor.opacity(0.17) : Color.secondary.opacity(0.07),
                                        in: RoundedRectangle(cornerRadius: 8))
                            .overlay(alignment: .topTrailing) {
                                if selected {
                                    Image(systemName: "checkmark.circle.fill")
                                        .foregroundStyle(Color.accentColor).padding(5)
                                }
                            }
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(app.name)
                        .accessibilityAddTraits(selected ? .isSelected : [])
                        .disabled(!selected && watcher.watchedApps.count >= WatchedApp.maximumSelections)
                    }
                }
                .padding(3)
            }
            HStack {
                Spacer()
                Button("Finder’dan ekle", action: watcher.chooseApps)
                    .disabled(watcher.watchedApps.count >= WatchedApp.maximumSelections)
                Button("Tamam") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 540, height: 425)
        .onAppear { installed = WatchedApp.installed() }
    }
}

private struct WatcherView: View {
    @ObservedObject var watcher: Watcher
    @State private var showingApps = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("MITRE-RAG Canlı Kanıt").font(.title2.bold())
            Text("Seçtiğin olayları yerel web paneline gönderir.")
                .foregroundStyle(.secondary)
            Toggle("Mac güvenlik ayarlarını salt okunur denetle", isOn: $watcher.auditEnabled)
                .disabled(watcher.running || watcher.pairing)
            Button("İzlenecek uygulamaları seç") { showingApps = true }
                .disabled(watcher.running || watcher.pairing)
                .sheet(isPresented: $showingApps) { AppSelectionView(watcher: watcher) }
            if !watcher.watchedApps.isEmpty {
                ScrollView {
                    VStack(alignment: .leading, spacing: 8) {
                        ForEach(watcher.watchedApps) { app in
                            HStack {
                                Image(nsImage: app.icon())
                                    .resizable().interpolation(.high).aspectRatio(contentMode: .fit)
                                    .frame(width: 18, height: 18)
                                    .accessibilityHidden(true)
                                Text(app.name).lineLimit(1)
                                Spacer()
                                Button("Kaldır") { watcher.removeApp(id: app.id) }
                                    .disabled(watcher.running || watcher.pairing)
                            }
                        }
                    }
                }
                .frame(height: min(CGFloat(watcher.watchedApps.count * 29), 145))
            }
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
                        .disabled((watcher.targets.isEmpty && watcher.watchedApps.isEmpty && !watcher.auditEnabled)
                                  || watcher.code.isEmpty || watcher.pairing)
                }
            }
            Text(watcher.status).foregroundStyle(.secondary)
        }
        .padding(24)
        .frame(width: 485)
    }
}

private struct MenuBarLabelView: View {
    @ObservedObject var watcher: Watcher
    @ObservedObject var metrics: SystemMetricsMonitor

    private var symbolName: String {
        if metrics.snapshot.activeSpikeDirection != nil {
            return "exclamationmark.shield.fill"
        }
        return watcher.running ? "shield.lefthalf.filled" : "shield"
    }

    var body: some View {
        HStack(spacing: 4) {
            Image(systemName: symbolName)
            if metrics.showMemoryInMenuBar, !metrics.snapshot.menuBarMemoryShort.isEmpty {
                Text(metrics.snapshot.menuBarMemoryShort)
                    .monospacedDigit()
            }
        }
        .accessibilityLabel("MITRE-RAG Canlı Kanıt")
    }
}

private struct MetricRow: View {
    let title: String
    let value: String
    let detail: String?
    let percent: Double?

    private var tint: Color {
        guard let percent else { return .accentColor }
        if percent >= 90 { return .red }
        if percent >= 75 { return .orange }
        return .accentColor
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline) {
                Text(title).font(.caption).foregroundStyle(.secondary)
                Spacer()
                if let detail {
                    Text(detail).font(.caption).foregroundStyle(.secondary).monospacedDigit()
                }
                Text(value).font(.caption.weight(.semibold)).monospacedDigit()
            }
            if let percent {
                ProgressView(value: percent, total: 100)
                    .tint(tint)
                    .controlSize(.small)
            }
        }
    }
}

private struct MenuBarPopoverView: View {
    @ObservedObject var watcher: Watcher
    @ObservedObject var metrics: SystemMetricsMonitor
    @Environment(\.openWindow) private var openWindow

    private var thermalColor: Color {
        switch metrics.snapshot.thermalLevel {
        case .normal: return .green
        case .fair: return .orange
        case .high: return .red
        }
    }

    private var monitoringLine: String {
        guard watcher.running else {
            return "Panel bağlantısı kapalı · Ajan penceresinden eşleştir"
        }
        var parts = ["\(watcher.watchedApps.count) uygulama", "\(watcher.targets.count) dosya"]
        if watcher.auditEnabled { parts.append("güvenlik denetimi açık") }
        return parts.joined(separator: " · ")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("MITRE-RAG", systemImage: watcher.running ? "shield.lefthalf.filled" : "shield")
                    .font(.headline)
                Spacer()
                HStack(spacing: 5) {
                    Circle()
                        .fill(watcher.running ? Color.green : Color.secondary)
                        .frame(width: 7, height: 7)
                    Text(watcher.running ? "Bağlı" : "Hazır")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(watcher.running ? .primary : .secondary)
                }
            }

            Divider()

            VStack(alignment: .leading, spacing: 10) {
                MetricRow(
                    title: "RAM",
                    value: metrics.snapshot.memoryPercentLabel,
                    detail: metrics.snapshot.memorySummary,
                    percent: metrics.snapshot.memoryPercent
                )
                MetricRow(
                    title: "CPU",
                    value: metrics.snapshot.cpuPercentLabel,
                    detail: nil,
                    percent: metrics.snapshot.cpuPercent
                )
                MetricRow(
                    title: "Disk",
                    value: metrics.snapshot.diskSummary,
                    detail: nil,
                    percent: metrics.snapshot.diskUsedPercent
                )
                HStack(alignment: .firstTextBaseline) {
                    Text("Ağ").font(.caption).foregroundStyle(.secondary)
                    if let dir = metrics.snapshot.activeSpikeDirection {
                        Text(dir == "upload" ? "Yüksek yükleme" : "Yüksek indirme")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.white)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1)
                            .background(Color.red, in: Capsule())
                    }
                    Spacer()
                    Text(metrics.snapshot.networkSummary)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(metrics.snapshot.activeSpikeDirection != nil ? .red : .primary)
                        .monospacedDigit()
                }
                HStack {
                    Text("Termal durum").font(.caption).foregroundStyle(.secondary)
                    Spacer()
                    HStack(spacing: 5) {
                        Circle().fill(thermalColor).frame(width: 6, height: 6)
                        Text(metrics.snapshot.thermalLabel).font(.caption.weight(.medium))
                    }
                    Text("·").foregroundStyle(.tertiary)
                    Text("Süre \(metrics.snapshot.uptimeLabel)")
                        .font(.caption).foregroundStyle(.secondary).monospacedDigit()
                }
            }

            Divider()

            VStack(alignment: .leading, spacing: 6) {
                Text("Canlı izleme").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                Text(monitoringLine)
                    .font(.caption)
                    .foregroundStyle(.primary)
                    .fixedSize(horizontal: false, vertical: true)
                Toggle("Menü çubuğunda RAM % göster", isOn: $metrics.showMemoryInMenuBar)
                    .toggleStyle(.checkbox)
                    .controlSize(.small)
                    .font(.caption)
            }

            Divider()

            HStack(spacing: 8) {
                Button("Paneli Aç") {
                    NSWorkspace.shared.open(URL(string: "http://127.0.0.1:8503/")!)
                }
                Button("Pencere") {
                    NSApp.activate(ignoringOtherApps: true)
                    openWindow(id: "live-evidence")
                }
                Spacer()
                Button("Çıkış") {
                    NSApplication.shared.terminate(nil)
                }
            }
            .controlSize(.small)
        }
        .padding(14)
        .frame(width: 292)
        .onAppear { metrics.refreshNow() }
    }
}

@main
struct LiveEvidenceApp: App {
    @NSApplicationDelegateAdaptor(LiveEvidenceDelegate.self) private var appDelegate

    var body: some Scene {
        Window("MITRE-RAG Canlı Kanıt", id: "live-evidence") {
            WatcherView(watcher: appDelegate.watcher)
                .onOpenURL(perform: appDelegate.openLink)
        }
        .windowResizability(.contentSize)

        MenuBarExtra {
            MenuBarPopoverView(watcher: appDelegate.watcher, metrics: appDelegate.metrics)
        } label: {
            MenuBarLabelView(watcher: appDelegate.watcher, metrics: appDelegate.metrics)
        }
        .menuBarExtraStyle(.window)
    }
}
