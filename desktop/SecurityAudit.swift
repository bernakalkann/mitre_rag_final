import Foundation

struct SecurityControl: Encodable {
    let id: String
    let status: String
    let evidence: String
    let method: String
}

struct SecurityScan: Encodable {
    let id = UUID()
    let observedAt: Date
    let requestID: UUID?
    let controls: [SecurityControl]

    enum CodingKeys: String, CodingKey {
        case id, controls
        case observedAt = "observed_at"
        case requestID = "request_id"
    }
}

enum SecurityAudit {
    static let deviceID: UUID = {
        let key = "security-audit-device-id"
        if let stored = UserDefaults.standard.string(forKey: key), let id = UUID(uuidString: stored) { return id }
        let id = UUID()
        UserDefaults.standard.set(id.uuidString, forKey: key)
        return id
    }()

    static func collect(requestID: UUID?) -> SecurityScan {
        let controls = [
            check("firewall", "/usr/libexec/ApplicationFirewall/socketfilterfw", ["--getglobalstate"],
                  on: "firewall is enabled", off: "firewall is disabled"),
            check("filevault", "/usr/bin/fdesetup", ["status"], on: "filevault is on", off: "filevault is off"),
            check("gatekeeper", "/usr/sbin/spctl", ["--status"], on: "assessments enabled", off: "assessments disabled"),
            check("sip", "/usr/bin/csrutil", ["status"],
                  on: "system integrity protection status: enabled", off: "system integrity protection status: disabled"),
            remoteLogin(),
        ]
        return SecurityScan(observedAt: Date(), requestID: requestID, controls: controls)
    }

    private static func remoteLogin() -> SecurityControl {
        let primary = check("ssh", "/usr/sbin/systemsetup", ["-getremotelogin"], on: "remote login: on", off: "remote login: off")
        if ["on", "off"].contains(primary.status) { return primary }

        let fallback = check("ssh", "/bin/launchctl", ["print-disabled", "system"],
                             on: "\"com.openssh.sshd\" => enabled", off: "\"com.openssh.sshd\" => disabled")
        return ["on", "off"].contains(fallback.status) ? fallback : primary
    }

    private static func check(_ id: String, _ path: String, _ arguments: [String],
                              on: String, off: String) -> SecurityControl {
        let method = ([URL(fileURLWithPath: path).lastPathComponent] + arguments).joined(separator: " ")
        func result(_ status: String, _ evidence: String) -> SecurityControl {
            SecurityControl(id: id, status: status, evidence: evidence, method: method)
        }

        let process = Process()
        let pipe = Pipe()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        process.environment = ["LC_ALL": "C", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        process.standardOutput = pipe
        process.standardError = pipe
        do { try process.run() }
        catch { return result("error", "Sistem komutu başlatılamadı.") }

        let timeout = DispatchWorkItem {
            if process.isRunning { process.terminate() }
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + 4, execute: timeout)
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        timeout.cancel()
        let output = String(decoding: data, as: UTF8.self).lowercased()
        if process.terminationReason == .uncaughtSignal {
            return result("error", "Sistem komutu yanıt süresini aştı veya kesildi.")
        }
        if ["administrator access", "permission denied", "operation not permitted", "must be run as root"]
            .contains(where: output.contains) {
            return result("permission", "Salt okunur kontrol için sistem erişim izni gerekiyor.")
        }
        if process.terminationStatus != 0 {
            if output.contains("unknown volume or device specifier") {
                return result("error", "Sistem aracı başlangıç birimini tanımlayamadı.")
            }
            return result("error", "Sistem komutu çıkış kodu: \(process.terminationStatus).")
        }
        if id == "sip" && output.contains("custom configuration") {
            return result("info", "Sistem aracı özel SIP yapılandırması bildirdi.")
        }
        if let line = output.split(separator: "\n").first(where: { $0.contains(on) || $0.contains(off) }) {
            return result(line.contains(on) ? "on" : "off", String(line).trimmingCharacters(in: .whitespaces))
        }
        return result("unknown", "Komut güvenilir bir açık veya kapalı durumu döndürmedi.")
    }
}
