import Darwin
import Foundation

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

    var menuBarMemoryShort: String {
        guard let pct = memoryPercent else { return "" }
        return "\(Int(pct.rounded()))%"
    }
}

private struct CPUTicks {
    let user: UInt64
    let system: UInt64
    let idle: UInt64
    let nice: UInt64

    var active: UInt64 { user + system + nice }
    var total: UInt64 { user + system + nice + idle }
}

@MainActor
final class SystemMetricsMonitor: ObservableObject {
    private static let showPercentKey = "menuBarShowMemoryPercent"

    @Published private(set) var snapshot: SystemSnapshot
    @Published var showMemoryInMenuBar: Bool {
        didSet { UserDefaults.standard.set(showMemoryInMenuBar, forKey: Self.showPercentKey) }
    }

    private var previousCPU: CPUTicks?
    private var timerTask: Task<Void, Never>?

    init() {
        showMemoryInMenuBar = UserDefaults.standard.bool(forKey: Self.showPercentKey)
        previousCPU = Self.readCPUTicks()
        snapshot = Self.collect(previousCPU: nil)
        start()
    }

    deinit {
        timerTask?.cancel()
    }

    func refreshNow() {
        let currentCPU = Self.readCPUTicks()
        let cpuPercent = Self.computeCPUPercent(previous: previousCPU, current: currentCPU)
        previousCPU = currentCPU
        snapshot = Self.collect(cpuPercentOverride: cpuPercent)
    }

    private func start() {
        timerTask?.cancel()
        timerTask = Task { [weak self] in
            // Kısa ilk bekleme: ikinci CPU örneği hemen gelsin.
            try? await Task.sleep(for: .milliseconds(800))
            while !Task.isCancelled {
                self?.refreshNow()
                try? await Task.sleep(for: .seconds(3))
            }
        }
    }

    private static func collect(previousCPU: CPUTicks? = nil, cpuPercentOverride: Double? = nil) -> SystemSnapshot {
        let totalMemory = ProcessInfo.processInfo.physicalMemory
        let usedMemory = readMemoryUsed(total: totalMemory)
        let memoryPercent: Double? = usedMemory.map { used in
            guard totalMemory > 0 else { return 0 }
            return min(max(Double(used) / Double(totalMemory) * 100.0, 0), 100)
        }

        let cpu: Double?
        if let override = cpuPercentOverride {
            cpu = override
        } else if let prev = previousCPU, let curr = readCPUTicks() {
            cpu = computeCPUPercent(previous: prev, current: curr)
        } else {
            cpu = nil
        }

        let (diskAvailable, diskTotal, diskUsedPercent) = readDiskUsage()
        let (thermalLabel, thermalLevel) = readThermalState()
        let uptimeLabel = formatUptime(ProcessInfo.processInfo.systemUptime)

        return SystemSnapshot(
            memoryUsedBytes: usedMemory,
            memoryTotalBytes: totalMemory,
            memoryPercent: memoryPercent,
            cpuPercent: cpu,
            diskAvailableBytes: diskAvailable,
            diskTotalBytes: diskTotal,
            diskUsedPercent: diskUsedPercent,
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
        // Etkinlik Monitörü "Kullanılan Bellek" yaklaşımı: App (internal - purgeable) + Wired + Compressed.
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
}
