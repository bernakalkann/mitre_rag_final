import AppKit
import Darwin
import Foundation

struct NetworkProcessSample: Encodable {
    let process: String
    let pid: Int32
    let rxBps: Int64
    let txBps: Int64
    let endpoints: [String]

    enum CodingKeys: String, CodingKey {
        case process
        case pid
        case rxBps = "rx_bps"
        case txBps = "tx_bps"
        case endpoints
    }
}

struct NetworkSpikeEvent: Encodable, Identifiable {
    let id: UUID
    let observedAt: Date
    let direction: String
    let rateBps: Int64
    let baselineBps: Int64
    let ratio: Double
    let durationSeconds: Int
    let interfaceName: String
    let topProcesses: [NetworkProcessSample]

    enum CodingKeys: String, CodingKey {
        case id
        case observedAt = "observed_at"
        case direction
        case rateBps = "rate_bps"
        case baselineBps = "baseline_bps"
        case ratio
        case durationSeconds = "duration_seconds"
        case interfaceName = "interface"
        case topProcesses = "top_processes"
    }
}

struct SystemTelemetryPayload: Encodable {
    let sampledAt: Date
    let memoryUsedBytes: UInt64?
    let memoryTotalBytes: UInt64
    let memoryPercent: Double?
    let cpuPercent: Double?
    let diskAvailableBytes: Int64?
    let diskTotalBytes: Int64?
    let diskUsedPercent: Double?
    let networkRxBps: Int64
    let networkTxBps: Int64
    let networkBaselineRxBps: Int64
    let networkBaselineTxBps: Int64
    let networkInterface: String
    let activeSpikeDirection: String?
    let thermalLabel: String
    let uptimeLabel: String

    enum CodingKeys: String, CodingKey {
        case sampledAt = "sampled_at"
        case memoryUsedBytes = "memory_used_bytes"
        case memoryTotalBytes = "memory_total_bytes"
        case memoryPercent = "memory_percent"
        case cpuPercent = "cpu_percent"
        case diskAvailableBytes = "disk_available_bytes"
        case diskTotalBytes = "disk_total_bytes"
        case diskUsedPercent = "disk_used_percent"
        case networkRxBps = "network_rx_bps"
        case networkTxBps = "network_tx_bps"
        case networkBaselineRxBps = "network_baseline_rx_bps"
        case networkBaselineTxBps = "network_baseline_tx_bps"
        case networkInterface = "network_interface"
        case activeSpikeDirection = "active_spike_direction"
        case thermalLabel = "thermal_label"
        case uptimeLabel = "uptime_label"
    }
}

struct SystemSnapshot {
    enum ThermalLevel {
        case normal
        case fair
        case high
    }

    let memoryUsedBytes: UInt64?
    let memoryTotalBytes: UInt64
    let memoryPercent: Double?
    let cpuPercent: Double?
    let diskAvailableBytes: Int64?
    let diskTotalBytes: Int64?
    let diskUsedPercent: Double?
    let networkRxBps: Double?
    let networkTxBps: Double?
    let networkBaselineRxBps: Double
    let networkBaselineTxBps: Double
    let networkInterface: String?
    let activeSpikeDirection: String?
    let liveSpikeDirection: String?
    let thermalLabel: String
    let thermalLevel: ThermalLevel
    let uptimeLabel: String
    let sampledAt: Date

    var memorySummary: String {
        let gib = 1_073_741_824.0
        let total = Double(memoryTotalBytes) / gib
        guard let used = memoryUsedBytes else {
            return String(format: "Ölçülemedi / %.0f GB", total)
        }
        return String(format: "%.1f / %.0f GB", Double(used) / gib, total)
    }

    var memoryPercentLabel: String {
        guard let pct = memoryPercent else { return "—" }
        return "%\(Int(pct.rounded()))"
    }

    var cpuPercentLabel: String {
        guard let pct = cpuPercent else { return "—" }
        return "%\(Int(pct.rounded()))"
    }

    var diskSummary: String {
        let gb = 1_000_000_000.0
        guard let available = diskAvailableBytes, let total = diskTotalBytes, total > 0 else {
            return "Ölçülemedi"
        }
        return String(format: "%.0f GB boş / %.0f GB", Double(available) / gb, Double(total) / gb)
    }

    var networkSummary: String {
        guard let rx = networkRxBps, let tx = networkTxBps else { return "Ölçülüyor…" }
        return "↓ \(Self.formatRate(rx)) · ↑ \(Self.formatRate(tx))"
    }

    var menuBarMemoryShort: String {
        guard let pct = memoryPercent else { return "" }
        return "\(Int(pct.rounded()))%"
    }

    var telemetryPayload: SystemTelemetryPayload {
        SystemTelemetryPayload(
            sampledAt: sampledAt,
            memoryUsedBytes: memoryUsedBytes,
            memoryTotalBytes: memoryTotalBytes,
            memoryPercent: memoryPercent.map { ($0 * 10).rounded() / 10 },
            cpuPercent: cpuPercent.map { ($0 * 10).rounded() / 10 },
            diskAvailableBytes: diskAvailableBytes,
            diskTotalBytes: diskTotalBytes,
            diskUsedPercent: diskUsedPercent.map { ($0 * 10).rounded() / 10 },
            networkRxBps: Int64(max(networkRxBps ?? 0, 0).rounded()),
            networkTxBps: Int64(max(networkTxBps ?? 0, 0).rounded()),
            networkBaselineRxBps: Int64(max(networkBaselineRxBps, 0).rounded()),
            networkBaselineTxBps: Int64(max(networkBaselineTxBps, 0).rounded()),
            networkInterface: networkInterface ?? "en0",
            activeSpikeDirection: liveSpikeDirection,
            thermalLabel: thermalLabel,
            uptimeLabel: uptimeLabel
        )
    }

    static func formatRate(_ bps: Double) -> String {
        if bps >= 1_000_000 {
            return String(format: "%.1f MB/s", bps / 1_000_000.0)
        }
        if bps >= 1_000 {
            return String(format: "%.0f KB/s", bps / 1_000.0)
        }
        return "0 KB/s"
    }
}

private struct CPUTicks {
    let user: UInt64
    let system: UInt64
    let idle: UInt64
    let nice: UInt64
}

private struct InterfaceCounters {
    let rx: UInt32
    let tx: UInt32
}

private struct NetworkSpikeDetector {
    static let windowSize = 60
    static let minWarmupSamples = 4
    static let sustainedSeconds = 2
    static let baselineMultiplier = 3.0
    static let uploadFloorBps = 400_000.0       // 400 KB/s (~3.2 Mbps)
    static let downloadFloorBps = 1_500_000.0   // 1.5 MB/s (~12 Mbps)
    static let cooldownSeconds: TimeInterval = 30
    static let highlightSeconds: TimeInterval = 12

    private var previousCounters: [String: InterfaceCounters] = [:]
    private var previousSampleDate: Date?
    private var rxHistory: [Double] = []
    private var txHistory: [Double] = []
    private var uploadStreak = 0
    private var downloadStreak = 0
    private var lastUploadAlert: Date?
    private var lastDownloadAlert: Date?
    private var lastHighlightDirection: String?
    private var lastHighlightUntil: Date?

    mutating func sample(now: Date = Date()) -> (
        rxBps: Double?, txBps: Double?, baseRxBps: Double, baseTxBps: Double,
        primaryInterface: String?, activeDirection: String?, liveDirection: String?, shouldWarmSnapshot: Bool, spikes: [NetworkSpikeEvent]
    ) {
        let current = Self.readCounters()
        defer {
            previousCounters = current
            previousSampleDate = now
        }
        let uploadBase = average(txHistory)
        let downloadBase = average(rxHistory)
        guard let prevDate = previousSampleDate else {
            return (nil, nil, downloadBase, uploadBase, current.keys.sorted().first, nil, nil, false, [])
        }
        let elapsed = now.timeIntervalSince(prevDate)
        guard elapsed >= 0.25 else {
            return (nil, nil, downloadBase, uploadBase, current.keys.sorted().first, activeHighlight(at: now), nil, false, [])
        }
        if elapsed > 10.0 {
            uploadStreak = 0
            downloadStreak = 0
            return (nil, nil, downloadBase, uploadBase, current.keys.sorted().first, nil, nil, false, [])
        }

        var totalRxDelta: UInt64 = 0
        var totalTxDelta: UInt64 = 0
        var busiestInterface = "en0"
        var busiestBytes: UInt64 = 0

        for (name, nowCounts) in current {
            guard let prevCounts = previousCounters[name] else { continue }
            let rxDelta = Self.delta32(previous: prevCounts.rx, current: nowCounts.rx)
            let txDelta = Self.delta32(previous: prevCounts.tx, current: nowCounts.tx)
            totalRxDelta += rxDelta
            totalTxDelta += txDelta
            let combined = rxDelta + txDelta
            if combined >= busiestBytes {
                busiestBytes = combined
                busiestInterface = name
            }
        }
        if busiestBytes == 0, let fallback = current.keys.sorted().first {
            busiestInterface = fallback
        }

        let rxBps = Double(totalRxDelta) / elapsed
        let txBps = Double(totalTxDelta) / elapsed

        var emitted: [NetworkSpikeEvent] = []
        var shouldWarmSnapshot = false

        let uploadHigh = txHistory.count >= Self.minWarmupSamples
            && txBps >= Self.uploadFloorBps
            && txBps >= uploadBase * Self.baselineMultiplier
        if uploadHigh {
            uploadStreak += 1
            if uploadStreak == 1 || isCooldownAlmostReady(last: lastUploadAlert, now: now) {
                shouldWarmSnapshot = true
            }
            if uploadStreak >= Self.sustainedSeconds, canAlert(last: lastUploadAlert, now: now) {
                lastUploadAlert = now
                lastHighlightDirection = "upload"
                lastHighlightUntil = now.addingTimeInterval(Self.highlightSeconds)
                let ratio = Self.computeRatio(rate: txBps, baseline: uploadBase)
                emitted.append(NetworkSpikeEvent(
                    id: UUID(),
                    observedAt: now,
                    direction: "upload",
                    rateBps: Int64(txBps.rounded()),
                    baselineBps: Int64(uploadBase.rounded()),
                    ratio: ratio,
                    durationSeconds: uploadStreak,
                    interfaceName: busiestInterface,
                    topProcesses: []
                ))
            }
        } else {
            uploadStreak = 0
            appendHistory(&txHistory, value: txBps)
        }

        let downloadHigh = rxHistory.count >= Self.minWarmupSamples
            && rxBps >= Self.downloadFloorBps
            && rxBps >= downloadBase * Self.baselineMultiplier
        if downloadHigh {
            downloadStreak += 1
            if downloadStreak == 1 || isCooldownAlmostReady(last: lastDownloadAlert, now: now) {
                shouldWarmSnapshot = true
            }
            if downloadStreak >= Self.sustainedSeconds, canAlert(last: lastDownloadAlert, now: now) {
                lastDownloadAlert = now
                lastHighlightDirection = "download"
                lastHighlightUntil = now.addingTimeInterval(Self.highlightSeconds)
                let ratio = Self.computeRatio(rate: rxBps, baseline: downloadBase)
                emitted.append(NetworkSpikeEvent(
                    id: UUID(),
                    observedAt: now,
                    direction: "download",
                    rateBps: Int64(rxBps.rounded()),
                    baselineBps: Int64(downloadBase.rounded()),
                    ratio: ratio,
                    durationSeconds: downloadStreak,
                    interfaceName: busiestInterface,
                    topProcesses: []
                ))
            }
        } else {
            downloadStreak = 0
            appendHistory(&rxHistory, value: rxBps)
        }

        let liveDir: String?
        if uploadStreak >= Self.sustainedSeconds {
            liveDir = "upload"
        } else if downloadStreak >= Self.sustainedSeconds {
            liveDir = "download"
        } else {
            liveDir = nil
        }
        let activeDir = liveDir ?? activeHighlight(at: now)
        return (rxBps, txBps, average(rxHistory), average(txHistory), busiestInterface, activeDir, liveDir, shouldWarmSnapshot, emitted)
    }

    private func activeHighlight(at now: Date) -> String? {
        guard let until = lastHighlightUntil, now < until else { return nil }
        return lastHighlightDirection
    }

    private func canAlert(last: Date?, now: Date) -> Bool {
        guard let last else { return true }
        return now.timeIntervalSince(last) >= Self.cooldownSeconds
    }

    private func isCooldownAlmostReady(last: Date?, now: Date) -> Bool {
        guard let last else { return false }
        let elapsed = now.timeIntervalSince(last)
        return elapsed >= Self.cooldownSeconds - 2.0 && elapsed < Self.cooldownSeconds
    }

    private func average(_ values: [Double]) -> Double {
        guard !values.isEmpty else { return 0 }
        return values.reduce(0, +) / Double(values.count)
    }

    private func appendHistory(_ values: inout [Double], value: Double) {
        values.append(value)
        if values.count > Self.windowSize {
            values.removeFirst(values.count - Self.windowSize)
        }
    }

    private static func computeRatio(rate: Double, baseline: Double) -> Double {
        let divisor = max(baseline, 10_000.0)
        return ((min(max(rate / divisor, 1.0), 999.9)) * 10).rounded() / 10
    }

    private static func delta32(previous: UInt32, current: UInt32) -> UInt64 {
        if current >= previous {
            return UInt64(current - previous)
        }
        let wrapped = UInt64(UInt32.max - previous) + UInt64(current) + 1
        return wrapped <= 500_000_000 ? wrapped : 0
    }

    private static func isPhysicalExternalInterface(_ name: String) -> Bool {
        name.hasPrefix("en") || name.hasPrefix("pdp_ip")
    }

    private static func readCounters() -> [String: InterfaceCounters] {
        var pointer: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&pointer) == 0, let head = pointer else { return [:] }
        defer { freeifaddrs(head) }

        var physical: [String: InterfaceCounters] = [:]
        var fallback: [String: InterfaceCounters] = [:]
        var cursor: UnsafeMutablePointer<ifaddrs>? = head
        while let current = cursor {
            let interface = current.pointee
            let flags = Int32(interface.ifa_flags)
            let isUp = (flags & IFF_UP) != 0 && (flags & IFF_RUNNING) != 0
            let isLoopback = (flags & IFF_LOOPBACK) != 0
            if isUp, !isLoopback, let addr = interface.ifa_addr, addr.pointee.sa_family == UInt8(AF_LINK),
               let rawData = interface.ifa_data, let rawName = interface.ifa_name {
                let name = String(cString: rawName)
                let data = rawData.assumingMemoryBound(to: if_data.self).pointee
                let counters = InterfaceCounters(rx: data.ifi_ibytes, tx: data.ifi_obytes)
                if isPhysicalExternalInterface(name) {
                    physical[name] = counters
                } else {
                    fallback[name] = counters
                }
            }
            cursor = interface.ifa_next
        }
        return physical.isEmpty ? fallback : physical
    }
}

@MainActor
final class SystemMetricsMonitor: ObservableObject {
    private static let showPercentKey = "menuBarShowMemoryPercent"

    @Published private(set) var snapshot: SystemSnapshot
    @Published var showMemoryInMenuBar: Bool {
        didSet { UserDefaults.standard.set(showMemoryInMenuBar, forKey: Self.showPercentKey) }
    }

    var onNetworkSpike: ((NetworkSpikeEvent) -> Void)?

    private var previousCPU: CPUTicks?
    private var networkDetector = NetworkSpikeDetector()
    private var warmNettopSnapshot: (date: Date, rows: [Int32: (name: String, rx: Int64, tx: Int64)])?
    private var timerTask: Task<Void, Never>?
    private var tickCount = 0

    init() {
        showMemoryInMenuBar = UserDefaults.standard.bool(forKey: Self.showPercentKey)
        previousCPU = Self.readCPUTicks()
        _ = networkDetector.sample()
        snapshot = Self.collect(
            cpuPercentOverride: nil,
            networkRxBps: nil,
            networkTxBps: nil,
            networkBaselineRxBps: 0,
            networkBaselineTxBps: 0,
            networkInterface: nil,
            activeSpikeDirection: nil,
            liveSpikeDirection: nil
        )
        start()
    }

    deinit {
        timerTask?.cancel()
    }

    func refreshNow() {
        sample(includeSystemMetrics: true)
    }

    private func start() {
        timerTask?.cancel()
        timerTask = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(900))
            while !Task.isCancelled {
                guard let self else { break }
                let fullRefresh = self.tickCount % 3 == 0
                self.tickCount += 1
                self.sample(includeSystemMetrics: fullRefresh)
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }

    private func sample(includeSystemMetrics: Bool) {
        let now = Date()
        let net = networkDetector.sample(now: now)
        if net.shouldWarmSnapshot {
            Task.detached(priority: .utility) { [weak self] in
                let rows = Self.readExternalNettopSnapshot()
                let takenAt = Date()
                await MainActor.run {
                    self?.warmNettopSnapshot = (takenAt, rows)
                }
            }
        }
        for spike in net.spikes {
            let handler = onNetworkSpike
            let baselineSnap = warmNettopSnapshot
            Task.detached(priority: .utility) {
                let processes = Self.captureTopNetworkProcesses(direction: spike.direction, baseline: baselineSnap)
                let enriched = NetworkSpikeEvent(
                    id: spike.id,
                    observedAt: spike.observedAt,
                    direction: spike.direction,
                    rateBps: spike.rateBps,
                    baselineBps: spike.baselineBps,
                    ratio: spike.ratio,
                    durationSeconds: spike.durationSeconds,
                    interfaceName: spike.interfaceName,
                    topProcesses: processes
                )
                await MainActor.run {
                    handler?(enriched)
                }
            }
        }

        if includeSystemMetrics {
            let currentCPU = Self.readCPUTicks()
            let cpuPercent = Self.computeCPUPercent(previous: previousCPU, current: currentCPU)
            previousCPU = currentCPU
            snapshot = Self.collect(
                cpuPercentOverride: cpuPercent,
                networkRxBps: net.rxBps,
                networkTxBps: net.txBps,
                networkBaselineRxBps: net.baseRxBps,
                networkBaselineTxBps: net.baseTxBps,
                networkInterface: net.primaryInterface,
                activeSpikeDirection: net.activeDirection,
                liveSpikeDirection: net.liveDirection
            )
        } else {
            snapshot = SystemSnapshot(
                memoryUsedBytes: snapshot.memoryUsedBytes,
                memoryTotalBytes: snapshot.memoryTotalBytes,
                memoryPercent: snapshot.memoryPercent,
                cpuPercent: snapshot.cpuPercent,
                diskAvailableBytes: snapshot.diskAvailableBytes,
                diskTotalBytes: snapshot.diskTotalBytes,
                diskUsedPercent: snapshot.diskUsedPercent,
                networkRxBps: net.rxBps ?? snapshot.networkRxBps,
                networkTxBps: net.txBps ?? snapshot.networkTxBps,
                networkBaselineRxBps: net.baseRxBps,
                networkBaselineTxBps: net.baseTxBps,
                networkInterface: net.primaryInterface ?? snapshot.networkInterface,
                activeSpikeDirection: net.activeDirection,
                liveSpikeDirection: net.liveDirection,
                thermalLabel: snapshot.thermalLabel,
                thermalLevel: snapshot.thermalLevel,
                uptimeLabel: snapshot.uptimeLabel,
                sampledAt: now
            )
        }
    }

    private static func collect(
        cpuPercentOverride: Double?,
        networkRxBps: Double?,
        networkTxBps: Double?,
        networkBaselineRxBps: Double,
        networkBaselineTxBps: Double,
        networkInterface: String?,
        activeSpikeDirection: String?,
        liveSpikeDirection: String?
    ) -> SystemSnapshot {
        let totalMemory = ProcessInfo.processInfo.physicalMemory
        let usedMemory = readMemoryUsed(total: totalMemory)
        let memoryPercent: Double? = usedMemory.map { used in
            guard totalMemory > 0 else { return 0 }
            return min(max(Double(used) / Double(totalMemory) * 100.0, 0), 100)
        }

        let (diskAvailable, diskTotal, diskUsedPercent) = readDiskUsage()
        let (thermalLabel, thermalLevel) = readThermalState()
        let uptimeLabel = formatUptime(ProcessInfo.processInfo.systemUptime)

        return SystemSnapshot(
            memoryUsedBytes: usedMemory,
            memoryTotalBytes: totalMemory,
            memoryPercent: memoryPercent,
            cpuPercent: cpuPercentOverride,
            diskAvailableBytes: diskAvailable,
            diskTotalBytes: diskTotal,
            diskUsedPercent: diskUsedPercent,
            networkRxBps: networkRxBps,
            networkTxBps: networkTxBps,
            networkBaselineRxBps: networkBaselineRxBps,
            networkBaselineTxBps: networkBaselineTxBps,
            networkInterface: networkInterface,
            activeSpikeDirection: activeSpikeDirection,
            liveSpikeDirection: liveSpikeDirection,
            thermalLabel: thermalLabel,
            thermalLevel: thermalLevel,
            uptimeLabel: uptimeLabel,
            sampledAt: Date()
        )
    }

    private static func readMemoryUsed(total: UInt64) -> UInt64? {
        var pageSize: vm_size_t = 0
        guard host_page_size(mach_host_self(), &pageSize) == KERN_SUCCESS, pageSize > 0 else {
            return nil
        }
        var stats = vm_statistics64()
        var count = mach_msg_type_number_t(MemoryLayout<vm_statistics64_data_t>.size / MemoryLayout<integer_t>.size)
        let status = withUnsafeMutablePointer(to: &stats) { pointer in
            pointer.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { rebound in
                host_statistics64(mach_host_self(), HOST_VM_INFO64, rebound, &count)
            }
        }
        guard status == KERN_SUCCESS else { return nil }
        let internalPages = UInt64(stats.internal_page_count)
        let purgeablePages = UInt64(stats.purgeable_count)
        let appPages = internalPages >= purgeablePages ? internalPages - purgeablePages : 0
        let usedPages = appPages + UInt64(stats.wire_count) + UInt64(stats.compressor_page_count)
        return min(usedPages * UInt64(pageSize), total)
    }

    private static func readCPUTicks() -> CPUTicks? {
        var load = host_cpu_load_info()
        var count = mach_msg_type_number_t(MemoryLayout<host_cpu_load_info_data_t>.size / MemoryLayout<integer_t>.size)
        let status = withUnsafeMutablePointer(to: &load) { pointer in
            pointer.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { rebound in
                host_statistics(mach_host_self(), HOST_CPU_LOAD_INFO, rebound, &count)
            }
        }
        guard status == KERN_SUCCESS else { return nil }
        return CPUTicks(
            user: UInt64(load.cpu_ticks.0),
            system: UInt64(load.cpu_ticks.1),
            idle: UInt64(load.cpu_ticks.2),
            nice: UInt64(load.cpu_ticks.3)
        )
    }

    private static func computeCPUPercent(previous: CPUTicks?, current: CPUTicks?) -> Double? {
        guard let previous, let current else { return nil }
        let userDelta = current.user >= previous.user ? current.user - previous.user : 0
        let sysDelta = current.system >= previous.system ? current.system - previous.system : 0
        let niceDelta = current.nice >= previous.nice ? current.nice - previous.nice : 0
        let idleDelta = current.idle >= previous.idle ? current.idle - previous.idle : 0
        let total = userDelta + sysDelta + niceDelta + idleDelta
        guard total > 0 else { return nil }
        return min(max(Double(userDelta + sysDelta + niceDelta) / Double(total) * 100.0, 0), 100)
    }

    private static func readDiskUsage() -> (Int64?, Int64?, Double?) {
        let root = URL(fileURLWithPath: "/")
        guard let values = try? root.resourceValues(forKeys: [
            .volumeTotalCapacityKey,
            .volumeAvailableCapacityForImportantUsageKey,
            .volumeAvailableCapacityKey,
        ]) else {
            return (nil, nil, nil)
        }
        let total = values.volumeTotalCapacity.map(Int64.init)
        let available = values.volumeAvailableCapacityForImportantUsage
            ?? values.volumeAvailableCapacity.map(Int64.init)
        guard let total, let available, total > 0 else {
            return (available, total, nil)
        }
        let used = max(total - available, 0)
        let usedPercent = min(max(Double(used) / Double(total) * 100.0, 0), 100)
        return (available, total, usedPercent)
    }

    private static func readThermalState() -> (String, SystemSnapshot.ThermalLevel) {
        switch ProcessInfo.processInfo.thermalState {
        case .nominal: return ("Normal", .normal)
        case .fair: return ("Ilık", .fair)
        case .serious: return ("Yüksek", .high)
        case .critical: return ("Kritik", .high)
        @unknown default: return ("Normal", .normal)
        }
    }

    private static func formatUptime(_ seconds: TimeInterval) -> String {
        let totalMinutes = max(Int(seconds) / 60, 0)
        let days = totalMinutes / (60 * 24)
        let hours = (totalMinutes % (60 * 24)) / 60
        let minutes = totalMinutes % 60
        if days > 0 {
            return "\(days)g \(hours)s"
        }
        if hours > 0 {
            return "\(hours)s \(minutes)dk"
        }
        return "\(minutes)dk"
    }

    private final class PipeBuffer: @unchecked Sendable {
        var data = Data()
    }

    private nonisolated static func runReadOnlyCommand(_ path: String, _ arguments: [String], timeoutSeconds: TimeInterval = 4) -> String? {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        let output = Pipe()
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
        } catch {
            return nil
        }
        try? output.fileHandleForWriting.close()

        let reader = output.fileHandleForReading
        let buffer = PipeBuffer()
        let done = DispatchSemaphore(value: 0)
        let maxBytes = 4 * 1024 * 1024
        DispatchQueue.global(qos: .utility).async {
            while true {
                let chunk = reader.availableData
                if chunk.isEmpty { break }
                if buffer.data.count < maxBytes {
                    let remaining = maxBytes - buffer.data.count
                    buffer.data.append(chunk.prefix(remaining))
                }
            }
            done.signal()
        }

        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while process.isRunning && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.05)
        }
        if process.isRunning {
            process.terminate()
            _ = done.wait(timeout: .now() + 0.5)
            try? reader.close()
            return nil
        }
        _ = done.wait(timeout: .now() + 1.0)
        try? reader.close()
        return String(data: buffer.data, encoding: .utf8)
    }

    private nonisolated static func resolveProcessName(pid: Int32, fallback: String) -> String {
        var buffer = [CChar](repeating: 0, count: 4096)
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        if length > 0 {
            let fullPath = String(cString: buffer)
            let name = URL(fileURLWithPath: fullPath).lastPathComponent
            if !name.isEmpty {
                return String(name.prefix(80))
            }
        }
        return String(fallback.prefix(80))
    }

    private nonisolated static func parseNettopSection(_ section: String) -> [Int32: (name: String, rx: Int64, tx: Int64)] {
        var map: [Int32: (name: String, rx: Int64, tx: Int64)] = [:]
        for rawLine in section.split(whereSeparator: \.isNewline) {
            let fields = rawLine.split(separator: ",", omittingEmptySubsequences: false)
            guard fields.count >= 3 else { continue }
            let procField = String(fields[0]).trimmingCharacters(in: .whitespaces)
            guard let dot = procField.lastIndex(of: "."),
                  let pid = Int32(procField[procField.index(after: dot)...]),
                  let rx = Int64(fields[1].trimmingCharacters(in: .whitespaces)),
                  let tx = Int64(fields[2].trimmingCharacters(in: .whitespaces)) else { continue }
            let shortName = String(procField[..<dot])
            map[pid] = (shortName, rx, tx)
        }
        return map
    }

    private nonisolated static func readExternalNettopSnapshot() -> [Int32: (name: String, rx: Int64, tx: Int64)] {
        guard let output = runReadOnlyCommand(
            "/usr/bin/nettop", ["-n", "-P", "-L", "1", "-x", "-t", "external", "-J", "bytes_in,bytes_out"], timeoutSeconds: 3
        ) else {
            return [:]
        }
        let sections = output.components(separatedBy: ",bytes_in,bytes_out,")
        guard let last = sections.last else { return [:] }
        return parseNettopSection(last)
    }

    private nonisolated static func captureTopNetworkProcesses(
        direction: String,
        baseline: (date: Date, rows: [Int32: (name: String, rx: Int64, tx: Int64)])?
    ) -> [NetworkProcessSample] {
        var rows: [(name: String, pid: Int32, rx: Int64, tx: Int64)] = []
        let now = Date()
        if let baseline, !baseline.rows.isEmpty, now.timeIntervalSince(baseline.date) <= 4.0 {
            let elapsed = max(now.timeIntervalSince(baseline.date), 0.5)
            let current = readExternalNettopSnapshot()
            for (pid, after) in current {
                let beforeRx = baseline.rows[pid]?.rx ?? 0
                let beforeTx = baseline.rows[pid]?.tx ?? 0
                let rxDelta = after.rx >= beforeRx ? Int64(Double(after.rx - beforeRx) / elapsed) : 0
                let txDelta = after.tx >= beforeTx ? Int64(Double(after.tx - beforeTx) / elapsed) : 0
                if rxDelta >= 25_000 || txDelta >= 25_000 {
                    rows.append((after.name, pid, rxDelta, txDelta))
                }
            }
        }
        if rows.isEmpty, let output = runReadOnlyCommand(
            "/usr/bin/nettop", ["-n", "-P", "-L", "2", "-s", "1", "-d", "-x", "-t", "external", "-J", "bytes_in,bytes_out"], timeoutSeconds: 5
        ) {
            let sections = output.components(separatedBy: ",bytes_in,bytes_out,")
            if sections.count >= 3 {
                for (pid, item) in parseNettopSection(sections[sections.count - 1]) {
                    if item.rx >= 25_000 || item.tx >= 25_000 {
                        rows.append((item.name, pid, item.rx, item.tx))
                    }
                }
            }
        }
        rows.sort { lhs, rhs in
            let primaryL = direction == "upload" ? lhs.tx : lhs.rx
            let primaryR = direction == "upload" ? rhs.tx : rhs.rx
            if primaryL != primaryR { return primaryL > primaryR }
            return (lhs.rx + lhs.tx) > (rhs.rx + rhs.tx)
        }
        let top = Array(rows.prefix(3))
        guard !top.isEmpty else { return [] }
        let endpointsByPID = readEndpoints(for: top.map(\.pid))
        return top.map { item in
            NetworkProcessSample(
                process: resolveProcessName(pid: item.pid, fallback: item.name),
                pid: item.pid,
                rxBps: item.rx,
                txBps: item.tx,
                endpoints: endpointsByPID[item.pid] ?? []
            )
        }
    }

    private nonisolated static func readEndpoints(for pids: [Int32]) -> [Int32: [String]] {
        let pidList = pids.map(String.init).joined(separator: ",")
        guard !pidList.isEmpty,
              let output = runReadOnlyCommand("/usr/sbin/lsof", ["-n", "-P", "-a", "-p", pidList, "-i4", "-i6"], timeoutSeconds: 3) else {
            return [:]
        }
        var map: [Int32: [String]] = [:]
        for line in output.split(whereSeparator: \.isNewline).dropFirst() {
            let parts = line.split(whereSeparator: \.isWhitespace)
            guard parts.count >= 9, let pid = Int32(parts[1]) else { continue }
            let nameField = parts.first(where: { $0.contains("->") }).map(String.init) ?? ""
            guard let arrow = nameField.range(of: "->") else { continue }
            let remote = String(nameField[arrow.upperBound...])
            if remote.hasPrefix("127.") || remote.hasPrefix("0.0.0.0:") || remote.hasPrefix("[::1]:")
                || remote.hasPrefix("[::]:") || remote.hasPrefix("[fe80:") {
                continue
            }
            var existing = map[pid] ?? []
            if existing.count < 3 && !existing.contains(remote) {
                existing.append(String(remote.prefix(90)))
                map[pid] = existing
            }
        }
        return map
    }
}
