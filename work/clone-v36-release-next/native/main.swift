import AppKit
import Foundation
import CoreFoundation
import UniformTypeIdentifiers
@preconcurrency import UserNotifications


// Pure presentation only. Native language remains German; English is explicit test copy.
private struct LauncherStartStatusProjection {
    enum Language: Equatable { case de, en }
    enum Service: Equatable { case idle, preparing, processObserved, delayed, unconfirmed, reported, failed, ended, transition }
    enum Pairing: Equatable { case waiting, link, requested, copied, openFailed, unavailable }
    var service: Service = .idle
    var pairing: Pairing = .waiting

    mutating func deadline(_ seconds: Int) {
        guard service == .preparing || service == .processObserved || service == .delayed else { return }
        if seconds == 30 { service = .unconfirmed }
        else if seconds == 15 { service = .delayed }
    }
    mutating func installed() {
        if service == .preparing { service = .processObserved }
    }
    func text(_ language: Language = .de) -> String {
        let german = language == .de
        let serviceText: String
        switch service {
        case .idle: serviceText = german ? "Dienst: Noch kein Start bestätigt." : "Service: Startup not yet confirmed."
        case .preparing: serviceText = german ? "Dienst: Start wird vorbereitet …" : "Service: Preparing startup…"
        case .processObserved: serviceText = german ? "Dienst: Prozess gestartet; Link wird erwartet …" : "Service: Process started; waiting for a link…"
        case .delayed: serviceText = german ? "Dienst: Start dauert länger; Link wird noch erwartet." : "Service: Startup is taking longer; still waiting for a link."
        case .unconfirmed: serviceText = german ? "Dienst: Start nach 30 Sekunden noch nicht bestätigt." : "Service: Startup still unconfirmed after 30 seconds."
        case .reported: serviceText = german ? "Dienst: Lokaler Kopplungslink wurde gemeldet." : "Service: A local pairing link was reported."
        case .failed: serviceText = german ? "Dienst: Startfehler gemeldet; Hinweis unten beachten." : "Service: Startup error reported; see the message below."
        case .ended: serviceText = german ? "Dienst: Prozess ist beendet." : "Service: Process has ended."
        case .transition: serviceText = german ? "Dienst: Zustand nach Wechsel-/Abschlussanforderung nicht bestätigt." : "Service: State after a transition/shutdown request is unconfirmed."
        }
        let pairingText: String
        switch pairing {
        case .waiting: pairingText = german ? "Kopplung: Link wird erwartet." : "Pairing: Waiting for a link."
        case .link: pairingText = german ? "Kopplung: Link vorhanden; im Outlook-Fenster prüfen." : "Pairing: Link available; check in the Outlook window."
        case .requested: pairingText = german ? "Kopplung: Öffnen an macOS übergeben; Verbindung dort prüfen." : "Pairing: Open request handed to macOS; check the connection there."
        case .copied: pairingText = german ? "Kopplung: Link kopiert; Verbindung im Browser prüfen." : "Pairing: Link copied; check the connection in the browser."
        case .openFailed: pairingText = german ? "Kopplung: Browser nicht geöffnet; Kopplungslink verwenden." : "Pairing: Browser did not open; use the pairing link."
        case .unavailable: pairingText = german ? "Kopplung: Aktueller Link nicht bestätigt." : "Pairing: Current link not confirmed."
        }
        let accounts = german ? "Konten: Unbekannt; Kontostatus im Outlook-Fenster prüfen." : "Accounts: Unknown; check account status in the Outlook window."
        return [serviceText, pairingText, accounts].joined(separator: "\n")
    }
}


// Public document identity only; never an account, API or Native authorization value.
private enum BrowserStartDocumentURL {
    static func make(_ original: URL, marker: UUID = UUID()) -> URL? {
        guard var parts = URLComponents(url: original, resolvingAgainstBaseURL: false) else { return nil }
        let scheme = parts.scheme, host = parts.host, port = parts.port
        let path = parts.percentEncodedPath, fragment = parts.percentEncodedFragment
        let item = "outlook-start=" + marker.uuidString.lowercased()
        if let query = parts.percentEncodedQuery, !query.isEmpty { parts.percentEncodedQuery = query + "&" + item }
        else { parts.percentEncodedQuery = item }
        guard let result = parts.url,
              let checked = URLComponents(url: result, resolvingAgainstBaseURL: false),
              checked.scheme == scheme, checked.host == host, checked.port == port,
              checked.percentEncodedPath == path, checked.percentEncodedFragment == fragment else { return nil }
        return result
    }
}

enum YahooNativeCallback {
    static let scheme = "de.outlook-lokal.yahoo"
    static let callback = scheme + ":/oauth/callback"
    static let route = "/bridge/mail/yahoo/handoff"

    enum Rejection: Error { case invalidCallback, invalidPairing }

    static func normalized(_ url: URL) throws -> URL {
        guard url.absoluteString.utf8.count <= 8192,
              let parts = URLComponents(url: url, resolvingAgainstBaseURL: false),
              parts.scheme == scheme, parts.host == nil, parts.port == nil,
              parts.user == nil, parts.password == nil,
              parts.percentEncodedPath == "/oauth/callback", parts.fragment == nil,
              let items = parts.queryItems, items.count <= 4 else { throw Rejection.invalidCallback }
        var values: [String: String] = [:]
        for item in items {
            guard ["code", "state", "error", "error_description"].contains(item.name),
                  values[item.name] == nil, let value = item.value,
                  value.utf8.allSatisfy({ (32...126).contains($0) }) else { throw Rejection.invalidCallback }
            values[item.name] = value
        }
        guard let state = values["state"],
              state.range(of: #"\A[A-Za-z0-9_-]{43}\z"#, options: .regularExpression) != nil,
              (values["code"] == nil) != (values["error"] == nil) else { throw Rejection.invalidCallback }
        var clean = URLComponents(string: callback)!
        var query = [URLQueryItem(name: "state", value: state)]
        if let code = values["code"] {
            guard (1...4096).contains(code.utf8.count),
                  code.utf8.allSatisfy({ (33...126).contains($0) }) else { throw Rejection.invalidCallback }
            query.append(URLQueryItem(name: "code", value: code))
        } else if let error = values["error"] {
            guard error.range(of: #"\A[A-Za-z0-9_.-]{1,128}\z"#, options: .regularExpression) != nil else { throw Rejection.invalidCallback }
            query.append(URLQueryItem(name: "error", value: error))
        }
        // Provider descriptions are never forwarded or shown as application HTML.
        clean.queryItems = query
        guard let result = clean.url else { throw Rejection.invalidCallback }
        return result
    }

    static func request(callbackURL: URL, pairingURL: URL) throws -> URLRequest {
        let accepted = try normalized(callbackURL)
        guard let paired = URLComponents(url: pairingURL, resolvingAgainstBaseURL: false),
              paired.scheme == "http", paired.host == "127.0.0.1",
              let port = paired.port, (1...65535).contains(port),
              paired.path == "/", paired.query == nil, paired.user == nil, paired.password == nil,
              let fragment = paired.fragment, fragment.hasPrefix("bridge="),
              String(fragment.dropFirst(7)).range(of: #"\A[a-f0-9]{64}\z"#, options: .regularExpression) != nil
        else { throw Rejection.invalidPairing }
        var target = URLComponents()
        target.scheme = "http"; target.host = "127.0.0.1"; target.port = port; target.path = route
        guard let endpoint = target.url else { throw Rejection.invalidPairing }
        var request = URLRequest(url: endpoint, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 40)
        request.httpMethod = "POST"
        request.setValue(String(fragment.dropFirst(7)), forHTTPHeaderField: "X-Outlook-Bridge")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject: ["callback": accepted.absoluteString])
        return request
    }
}

struct YahooCallbackReplay {
    enum Decision { case accept, replay, capacity, clock, invalid }
    private var entries: [String: TimeInterval] = [:]
    private var latest: TimeInterval?
    private let ttl: TimeInterval
    private let capacity: Int
    init(ttl: TimeInterval = 300, capacity: Int = 100) {
        self.ttl = ttl; self.capacity = capacity
    }
    mutating func admit(_ state: String, now: TimeInterval = Date().timeIntervalSince1970) -> Decision {
        guard now.isFinite, now >= 0, latest == nil || now >= latest! else { return .clock }
        guard state.range(of: #"\A[A-Za-z0-9_-]{43}\z"#, options: .regularExpression) != nil else { return .invalid }
        latest = now
        entries = entries.filter { $0.value + ttl > now }
        if entries[state] != nil { return .replay }
        guard entries.count < capacity else { return .capacity }
        entries[state] = now
        return .accept
    }
}

// Never forward the local pairing header to a redirect target.
final class YahooNoRedirect: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

struct GoogleDesktopOAuthClient: Codable {
    let clientId: String
    let clientSecret: String

    private struct Download: Decodable {
        struct Installed: Decodable {
            let client_id: String
            let client_secret: String
        }
        let installed: Installed
    }

    enum ImportError: Error {
        case invalidFile
        case keychainUnavailable
    }

    static let maximumImportSize = 64 * 1024

    static func decodeDownload(_ data: Data) throws -> GoogleDesktopOAuthClient {
        guard data.count <= maximumImportSize,
              let installed = try? JSONDecoder().decode(Download.self, from: data).installed,
              installed.client_id.range(of: #"\A[A-Za-z0-9_.-]{1,200}\.apps\.googleusercontent\.com\z"#,
                                        options: .regularExpression) != nil,
              (1...512).contains(installed.client_secret.utf8.count),
              installed.client_secret.utf8.allSatisfy({ (33...126).contains($0) }) else {
            throw ImportError.invalidFile
        }
        return GoogleDesktopOAuthClient(clientId: installed.client_id, clientSecret: installed.client_secret)
    }

    static func readDownload(_ url: URL) throws -> GoogleDesktopOAuthClient {
        guard try url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true else {
            throw ImportError.invalidFile
        }
        let input = try FileHandle(forReadingFrom: url)
        defer { try? input.close() }
        let data = try input.read(upToCount: maximumImportSize + 1) ?? Data()
        return try decodeDownload(data)
    }

    func storeInKeychain(using helper: URL, port: Int = 8765, admitted: () -> Bool = { false }) throws {
        try Self.updateKeychain(using: helper, action: "write", port: port, payload: JSONEncoder().encode([self]), admitted: admitted)
    }

    static func removeFromKeychain(using helper: URL, port: Int = 8765, admitted: () -> Bool = { false }) throws {
        try updateKeychain(using: helper, action: "clear", port: port, admitted: admitted)
    }

    private static func updateKeychain(using helper: URL, action: String, port: Int, payload: Data? = nil, admitted: () -> Bool) throws {
        guard (1024...65535).contains(port) else { throw ImportError.keychainUnavailable }
        let (process,pipes) = try OwnFoundationSpawn.makeAndRun(waitDeadline:.now()+5, cancelled:{false}, validate:admitted) {
        let process = Process()
        let input = Pipe()
        process.executableURL = helper
        process.arguments = [action, String(port), "google-oauth-client"]
        process.standardInput = input
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        return (process,[input])
        }
        let input=pipes[0]
        defer { try? input.fileHandleForReading.close(); try? input.fileHandleForWriting.close() }
        do {
            if let payload { try input.fileHandleForWriting.write(contentsOf: payload) }
            try input.fileHandleForWriting.close()
        } catch {
            try? input.fileHandleForWriting.close()
            if process.isRunning { process.terminate() }
            process.waitUntilExit()
            throw ImportError.keychainUnavailable
        }
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { throw ImportError.keychainUnavailable }
    }
}

private struct ReminderSnapshot: Decodable {
    struct Reminder: Decodable {
        let id: String
        let title: String
        let at: Double
        let kind: String?
        let itemId: String?
        let day: String?
        let davToken: String?
        var validTarget: Bool {
            if kind == "dav" { return nativeDavToken(davToken) != nil && itemId == nil && day == nil }
            return (kind == nil || kind == "task") && davToken == nil
        }
    }
    let enabled: Bool
    let requestId: String?
    let clearedIds: [String]?
    let preserveDavPending: Bool?
    let reminders: [Reminder]
}

private func nativeDavToken(_ value: String?) -> String? {
    guard let value,
          value.range(of: "^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$", options: .regularExpression) != nil,
          UUID(uuidString: value) != nil else { return nil }
    return value
}

private func nativeReminderUserInfo(_ reminder: ReminderSnapshot.Reminder) -> [String: Any] {
    var info: [String: Any] = ["at": reminder.at]
    if reminder.kind == "dav", let token = nativeDavToken(reminder.davToken) {
        info["kind"] = "dav"
        info["davToken"] = token
    } else if let itemId = reminder.itemId, let day = reminder.day {
        info["itemId"] = itemId
        info["day"] = day
        info["kind"] = reminder.kind ?? "calendar"
    }
    return info
}

private func nativeReminderShouldRemovePending(identifier: String, at: Double, kind: String?, now: Double, desired: Set<String>, preserveDav: Bool) -> Bool {
    return identifier.hasPrefix("outlook-calendar-") && !desired.contains(identifier) && at > now && !(preserveDav && kind == "dav")
}

private func nativeReminderDestination(_ info: [AnyHashable: Any]) -> [URLQueryItem]? {
    if info["kind"] as? String == "dav" {
        guard info["itemId"] == nil, info["day"] == nil,
              let token = nativeDavToken(info["davToken"] as? String) else { return nil }
        return [URLQueryItem(name: "reminderDavToken", value: token)]
    }
    guard info["davToken"] == nil, let kind = info["kind"] as? String,
          kind == "calendar" || kind == "task",
          let itemId = info["itemId"] as? String, !itemId.isEmpty,
          let day = info["day"] as? String else { return nil }
    return [URLQueryItem(name: "reminderItem", value: itemId),
            URLQueryItem(name: "reminderDay", value: day),
            URLQueryItem(name: "reminderKind", value: kind)]
}

@MainActor final class Launcher: NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate, NSWindowDelegate {
    private let window = NSWindow(
        contentRect: NSRect(x: 0, y: 0, width: 600, height: 760),
        styleMask: [.titled, .closable, .miniaturizable],
        backing: .buffered,
        defer: false
    )
    private static let mailTestPreference = "OutlookLocalNativeMailTestMode.v1"
    private var nativeMailTestMode = UserDefaults.standard.bool(forKey: Launcher.mailTestPreference)
    private var nativeMailWindow: AnyObject?
    private var nativeMailWindowGeneration: UUID?
    private var mailWindowCloseRequests = 0
    private var nativeQuitClosePending = false
    private var nativeMailNeedsRecovery = false
    private var mailModeTransition: UUID?
    private var nativeMailActorEpoch = UUID()
    private var mailModeOpenDeferred = false
    private var backendSpecification: NativeIdentityLaunchSpecification?
    private lazy var nativeMailTestButton = NSButton(title: "Eigenes Mailfenster testen", target: self, action: #selector(enableNativeMailTest))
    private lazy var chromeMailModeButton = NSButton(title: "Chrome-Modus", target: self, action: #selector(disableNativeMailTest))
    private let mailModeStatus = NSTextField(wrappingLabelWithString: "Standard: Chrome. Das eigene Mailfenster verwendet ein getrenntes Profil; Browserdaten werden nicht automatisch übernommen. Seine Funktionen sind noch im Testmodus.")

    private func profileSpecification(resources: URL) -> NativeIdentityLaunchSpecification? {
        guard #available(macOS 14.0, *) else { return nil }
        guard let value = NativeResourcePins.mailProfileLaunch(resources: resources), value.mailProfile,
              value.storage, value.signing, value.protection else { return nil }
        return value
    }
    private func updateMailModeControls() {
        let idle = !terminating && !restarting && mailModeTransition == nil && mailWindowCloseRequests == 0 && storageSetup?.isBusy != true && applicationOwner.current
        let resources = Bundle.main.resourceURL.flatMap { NativeCanonicalDirectory.resolve($0) }
        nativeMailTestButton.isEnabled = idle && resources.flatMap { profileSpecification(resources: $0) } != nil
        chromeMailModeButton.isEnabled = idle && nativeMailTestMode
        openButton.title = nativeMailTestMode ? "Mailfenster öffnen" : "Outlook öffnen"
        nativeMailTestButton.title = nativeMailTestMode ? "Native-Testmodus neu starten" : "Eigenes Mailfenster testen"
        if nativeMailTestMode { mailModeStatus.stringValue = "Eigenes Profil im Testmodus. Browserdaten werden nicht automatisch übernommen. Die neue Speicherung bleibt nach Aktivierung geschützt." }
        else { mailModeStatus.stringValue = "Standard: Chrome. Das eigene Mailfenster verwendet ein getrenntes Profil; Browserdaten werden nicht automatisch übernommen. Seine Funktionen sind noch im Testmodus." }
    }
    private func closeNativeMailWindow(requireClean: Bool = false, _ completion: @escaping (Bool) -> Void) {
        guard #available(macOS 14.0, *), let controller = nativeMailWindow as? NativeMailWindowController else { completion(!requireClean || !nativeMailNeedsRecovery); return }
        mailWindowCloseRequests += 1; updateMailModeControls()
        controller.requestClose { [weak self, weak controller] success in
            guard let self else { completion(false); return }
            self.mailWindowCloseRequests = max(0, self.mailWindowCloseRequests - 1)
            if success, let controller, self.nativeMailWindow === controller { self.nativeMailNeedsRecovery = !controller.completedSourceCleanup; self.nativeMailWindow = nil; self.nativeMailWindowGeneration = nil; self.nativeMailActorEpoch = UUID() }
            self.updateMailModeControls(); completion(success && (!requireClean || !self.nativeMailNeedsRecovery))
        }
    }
    private func finishMailModeTransition(_ transition: UUID) {
        guard mailModeTransition == transition else { return }
        mailModeTransition = nil
        let deferred = mailModeOpenDeferred; mailModeOpenDeferred = false
        updateMailModeControls()
        if deferred && !terminating && !restarting { openBrowser() }
    }
    private func refuseMailModeTransition(_ transition: UUID) {
        guard mailModeTransition == transition else { return }
        finishMailModeTransition(transition)
        mailModeStatus.stringValue = "Neue Speicherung bleibt aktiviert. Öffne den Native-Testmodus zur Wiederherstellung."
    }
    @objc private func enableNativeMailTest() {
        guard nativeMailTestButton.isEnabled, mailModeTransition == nil, !terminating, !restarting, mailWindowCloseRequests == 0, window.attachedSheet == nil,
              let raw = Bundle.main.resourceURL, let resources = NativeCanonicalDirectory.resolve(raw), profileSpecification(resources: resources) != nil else { return }
        let transition = UUID(); mailModeTransition = transition; updateMailModeControls()
        let alert = NSAlert(); alert.messageText = "Eigenes Mailfenster testen?"
        alert.informativeText = "Es verwendet ein eigenes Profil. Browserdaten werden nicht automatisch übernommen. Die Funktionen sind noch im Testmodus; die lokale Verbindung wird neu gestartet."
        alert.addButton(withTitle: "Testmodus öffnen"); alert.addButton(withTitle: "Abbrechen")
        alert.beginSheetModal(for: window) { [weak self] response in
            guard let self, self.mailModeTransition == transition else { return }
            guard response == .alertFirstButtonReturn, !self.terminating, !self.restarting else { self.finishMailModeTransition(transition); return }
            self.closeNativeMailWindow { [weak self] success in
                guard let self, self.mailModeTransition == transition else { return }
                guard success, !self.terminating, !self.restarting else { self.finishMailModeTransition(transition); return }
                self.restartMailMode(enabled: true, transition: transition, actorEpoch: self.nativeMailActorEpoch)
            }
        }
    }
    @objc private func disableNativeMailTest() {
        guard chromeMailModeButton.isEnabled, mailModeTransition == nil, !terminating, !restarting, window.attachedSheet == nil else { return }
        let transition = UUID(); mailModeTransition = transition; updateMailModeControls()
        closeNativeMailWindow(requireClean: true) { [weak self] success in
            guard let self, self.mailModeTransition == transition else { return }
            guard success, !self.terminating, !self.restarting, self.nativeMailWindow == nil, self.nativeMailWindowGeneration == nil,
                  let host = self.server, let ticket = self.backendTicket, ticket.current,
                  let control = host.mailProfileControlIfEstablished, control.isLive else { self.refuseMailModeTransition(transition); return }
            let actorEpoch = self.nativeMailActorEpoch
            control.request("status", args: [:]) { [weak self, weak host, weak ticket, weak control] result in
                DispatchQueue.main.async {
                    guard let self, self.mailModeTransition == transition else { return }
                    guard let host, let ticket, let control, self.server === host, self.backendTicket === ticket,
                          ticket.current, host.mailProfileControlIfEstablished === control, control.isLive, !self.terminating, !self.restarting,
                          self.nativeMailWindow == nil, self.nativeMailWindowGeneration == nil, self.nativeMailActorEpoch == actorEpoch,
                          self.mailWindowCloseRequests == 0 else { self.refuseMailModeTransition(transition); return }
                    guard case .success(let row) = result, let required = row["nativeRequired"] as? NSNumber,
                          CFGetTypeID(required) == CFBooleanGetTypeID(), !required.boolValue else { self.refuseMailModeTransition(transition); return }
                    self.restartMailMode(enabled: false, transition: transition, actorEpoch: actorEpoch)
                }
            }
        }
    }
    private func restartMailMode(enabled: Bool, transition: UUID, actorEpoch: UUID) {
        guard mailModeTransition == transition, nativeMailActorEpoch == actorEpoch, nativeMailWindow == nil, nativeMailWindowGeneration == nil, !terminating, !restarting, mailWindowCloseRequests == 0, storageSetup?.isBusy != true, applicationOwner.current,
              let raw = Bundle.main.resourceURL, let resources = NativeCanonicalDirectory.resolve(raw),
              !enabled || profileSpecification(resources: resources) != nil else { finishMailModeTransition(transition); return }
        launcherLifecycleDisplay()
        restarting = true; let generation = UUID(); restartGeneration = generation
        let lifetime = backendLifetime, oldStorage = backendStorageWork, signing = signingWork, configuration = configurationWork
        lifetime.requestQuit(); certificates?.retire()
        openButton.isEnabled = false; copyLinkButton.isEnabled = false; nativeMailTestButton.isEnabled = false; chromeMailModeButton.isEnabled = false
        setGoogleConfigurationActionsEnabled(false); updateStorageControls()
        status.stringValue = "Die lokale Verbindung wird neu gestartet …"
        let privateWork = DispatchGroup(); privateWork.enter()
        if let certificates { certificates.whenWorkDrained { privateWork.leave() } } else { privateWork.leave() }
        let restart = restartWork; restart.enter()
        DispatchQueue.global(qos: .utility).async { [weak self] in
            defer { restart.leave() }
            let outcome = NativeStorageRestartDrain.wait(lifetime: lifetime, privateWork: privateWork,
                configuration: configuration, signing: signing, storage: oldStorage, deadline: .now() + 10, grace: 2)
            DispatchQueue.main.async {
                guard let self, self.mailModeTransition == transition, !self.terminating, self.restarting, self.restartGeneration == generation else { return }
                guard self.nativeMailActorEpoch == actorEpoch, self.nativeMailWindow == nil, self.nativeMailWindowGeneration == nil, self.mailWindowCloseRequests == 0 else { self.restarting = false; self.restartGeneration = nil; self.refuseMailModeTransition(transition); return }
                guard outcome.complete else {
                    self.restarting = false; self.restartGeneration = nil; self.finishMailModeTransition(transition)
                    self.status.stringValue = "Neustart noch nicht bestätigt. Bitte Outlook Lokal beenden und erneut öffnen."; return
                }
                self.nativeMailTestMode = enabled; UserDefaults.standard.set(enabled, forKey: Launcher.mailTestPreference)
                self.server = nil; self.serverInput = nil; self.certificates = nil; self.browserLink = nil
                self.backendTicket = nil; self.backendLifetime = NativeBackendLifetime(); self.backendSpecification = nil
                self.identityEstablishStarted = false; self.storageConnected = false; self.buffer.removeAll(); self.errorBuffer.removeAll(); self.serverStartFailure = nil
                self.pendingYahooCallbacks.removeAll(); self.yahooCallbackNotice = nil
                self.restarting = false; self.restartGeneration = nil; self.setGoogleConfigurationActionsEnabled(true)
                self.start(); self.finishMailModeTransition(transition)
            }
        }
    }
    @available(macOS 14.0, *)
    private func openNativeMailTestWindow() {
        if mailModeTransition != nil { mailModeOpenDeferred = true; return }
        guard !terminating, !restarting, mailWindowCloseRequests == 0 else { return }
        if let existing = nativeMailWindow as? NativeMailWindowController { existing.show(); deliverNativeReminder(existing); status.stringValue = "Eigenes Mailfenster geöffnet (Testmodus)."; return }
        guard !terminating, !restarting, mailWindowCloseRequests == 0, let host = server, let ticket = backendTicket, ticket.current,
              let specification = backendSpecification, specification.mailProfile,
              host.mailProfileControlIfEstablished?.isLive == true, let pairingURL = browserLink else {
            status.stringValue = "Das eigene Mailfenster wartet auf die private Verbindung. Zum Wiederherstellen den Native-Testmodus neu starten."; return
        }
        let generation = UUID(); nativeMailWindowGeneration = generation; nativeMailActorEpoch = UUID()
        do {
            let controller = try NativeMailWindowController(host: host, specification: specification, pairingURL: pairingURL) { [weak self] in
                guard let self, self.nativeMailWindowGeneration == generation else { return }
                if let controller = self.nativeMailWindow as? NativeMailWindowController { self.nativeMailNeedsRecovery = !controller.completedSourceCleanup }
                self.nativeMailWindow = nil; self.nativeMailWindowGeneration = nil; self.nativeMailActorEpoch = UUID()
            }
            nativeMailWindow = controller; controller.show(); deliverNativeReminder(controller); status.stringValue = "Eigenes Mailfenster geöffnet (Testmodus)."
        } catch { nativeMailWindowGeneration = nil; status.stringValue = "Das eigene Mailfenster konnte nicht geöffnet werden. Die neue Speicherung wurde nicht zurückgesetzt." }
    }

    @available(macOS 14.0, *)
    private func deliverNativeReminder(_ controller: NativeMailWindowController) {
        if mailModeTransition != nil { mailModeOpenDeferred = true; return }
        guard let destination = reminderDestination, !destination.isEmpty, let generation = nativeMailWindowGeneration else { return }
        let actorEpoch = nativeMailActorEpoch
        controller.showReminder(destination) { [weak self, weak controller] accepted in
            DispatchQueue.main.async {
                guard let self else { return }
                if self.mailModeTransition != nil { self.mailModeOpenDeferred = true; return }
                guard accepted, let controller, self.nativeMailWindow === controller, self.nativeMailActorEpoch == actorEpoch,
                      self.nativeMailWindowGeneration == generation, self.reminderDestination == destination else { return }
                // Accepted by the original handler, not proof that an event exists.
                self.reminderDestination = nil
            }
        }
    }

    private let status = NSTextField(wrappingLabelWithString: "Lass diese App während der Nutzung geöffnet.")
    private let launcherSummary = NSTextField(wrappingLabelWithString: LauncherStartStatusProjection().text())
    private var launcherStatusProjection = LauncherStartStatusProjection()
    private var launcherStatusGeneration = UUID()
    private var launcherStatusTasks: [DispatchWorkItem] = []
    private let notificationStatus = NSTextField(wrappingLabelWithString: "macOS-Mitteilungen werden geprüft …")
    private lazy var openButton = NSButton(title: "Outlook öffnen", target: self, action: #selector(openBrowser))
    private lazy var copyLinkButton = NSButton(title: "Kopplungslink kopieren", target: self, action: #selector(copyBrowserLink))
    private lazy var notificationTestButton = NSButton(title: "Test in 5 Sekunden", target: self, action: #selector(sendTestNotification))
    private lazy var notificationPermissionButton = NSButton(title: "Mitteilungen erlauben", target: self, action: #selector(requestNotificationPermission))
    private lazy var notificationRefreshButton = NSButton(title: "Status prüfen", target: self, action: #selector(checkNotificationPermission))
    @MainActor private lazy var notificationSetup = NativeNotificationSetup(
        center: NativeSystemNotificationSetupCenter(center: UNUserNotificationCenter.current()),
        changed: { [weak self] state in
            guard let self, !self.terminating else { return }
            self.notificationStatus.stringValue = state.message
            self.notificationPermissionButton.isEnabled = !state.busy && state.canRequest
            self.notificationTestButton.isEnabled = !state.busy && state.canTest
            self.notificationRefreshButton.isEnabled = !state.busy
        }, permissionAvailable: { [weak self] in
            guard let self, !self.terminating else { return }
            self.retryRemindersAfterPermissionChange()
        })
    private lazy var googleImportButton = NSButton(title: "Google-Anmeldung konfigurieren", target: self, action: #selector(importGoogleClient))
    private lazy var googleRemoveButton = NSButton(title: "Lokale Google-Konfiguration entfernen", target: self, action: #selector(removeGoogleClient))
    private var server: NativeIdentityHost?
    private var backendLifetime = NativeBackendLifetime()
    private let configurationWork = DispatchGroup()
    private let signingWork = DispatchGroup()
    private let storageWork = DispatchGroup()
    private let restartWork = DispatchGroup()
    private var backendStorageWork = DispatchGroup()
    private var restarting = false
    private var restartGeneration: UUID?
    private var storageBuildSupported = false
    private var storageConnected = false
    private var pendingStorageService: NativeStorageHostService?
    private var storageSetup: NativeStorageSetupController?
    private let storageStatus = NSTextField(wrappingLabelWithString: "Erweiterte E-Mail-Ordner werden beim Start geprüft.")
    private lazy var storageEnableButton = NSButton(title: "Erweiterte E-Mail-Ordner einrichten", target: self, action: #selector(enableStorage))
    private let applicationOwner = NativeLauncherOwnerLifetime()
    private var backendTicket: NativeBackendLaunch?
    private var identityEstablishStarted = false
    private var terminating = false
    private var certificates: (any NativeLauncherCertificateControls)?
    private var errorBuffer = Data()
    private let certificateStatus = NSTextField(wrappingLabelWithString: "Private Zertifikate werden nach dem Start verfügbar.")
    private lazy var certificateImportButton = NSButton(title: "Zertifikat hinzufügen", target: self, action: #selector(importCertificate))
    private lazy var certificateManageButton = NSButton(title: "Zertifikate verwalten", target: self, action: #selector(manageCertificates))
    private lazy var certificateCancelButton = NSButton(title: "Vorgang abbrechen", target: self, action: #selector(cancelCertificate))
    private var configuredPort: Int? {
        let value = ProcessInfo.processInfo.environment["OUTLOOK_API_PORT"] ?? "8765"
        let normalized = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let number = Int(normalized.isEmpty ? "8765" : normalized), (1024...65535).contains(number) else { return nil }
        return number
    }
    private var serverInput: FileHandle?
    private var browserLink: URL?
    private var serverStartFailure: String?
    private var reminderDestination: [URLQueryItem]?
    private var buffer = Data()
    private var nextReminders: ReminderSnapshot?
    private var latestReminders: ReminderSnapshot?
    private var remindersAwaitingPermission = false
    private var applyingReminders = false
    private var pendingYahooCallbacks: [(URL, Date)] = []
    private var yahooCallbackReplay = YahooCallbackReplay()
    private var yahooCallbackNotice: String?
    private let yahooRedirectBlocker = YahooNoRedirect()
    private lazy var yahooHandoffSession: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpShouldSetCookies = false
        configuration.urlCache = nil
        configuration.connectionProxyDictionary = [:]
        return URLSession(configuration: configuration, delegate: yahooRedirectBlocker, delegateQueue: nil)
    }()

    func application(_ application: NSApplication, open urls: [URL]) {
        guard !terminating, !restarting else {
            showYahooCallbackNotice("Die lokale Verbindung wird gerade beendet oder neu gestartet. Bitte die Anmeldung anschließend erneut prüfen.")
            return
        }
        let callbacks = urls.filter { $0.scheme == YahooNativeCallback.scheme }
        if callbacks.count > 4 { showYahooCallbackNotice("Zu viele Yahoo-Rücksprünge auf einmal. Öffnen Sie die Anmeldungen nacheinander.") }
        for url in callbacks.prefix(4) {
            guard let accepted = try? YahooNativeCallback.normalized(url),
                  let state = URLComponents(url: accepted, resolvingAgainstBaseURL: false)?.queryItems?.first(where: { $0.name == "state" })?.value else {
                showYahooCallbackNotice("Der Yahoo-Rücksprung ist ungültig. Starten Sie die Anmeldung in Outlook erneut.")
                continue
            }
            switch yahooCallbackReplay.admit(state) {
            case .accept: break
            case .replay:
                showYahooCallbackNotice("Diese Yahoo-Anmeldung wurde bereits entgegengenommen. Prüfen Sie den Anmeldestand in Outlook.")
                continue
            case .capacity:
                showYahooCallbackNotice("Zu viele Yahoo-Rücksprünge in kurzer Zeit. Warten Sie fünf Minuten und beginnen Sie die Anmeldung in Outlook erneut.")
                continue
            case .clock:
                showYahooCallbackNotice("Die Systemuhr wurde zurückgestellt. Prüfen Sie Datum und Uhrzeit und starten Sie Outlook neu, bevor Sie Yahoo erneut anmelden.")
                continue
            case .invalid:
                showYahooCallbackNotice("Der Yahoo-Rücksprung ist ungültig. Starten Sie die Anmeldung in Outlook erneut.")
                continue
            }
            if browserLink == nil {
                if pendingYahooCallbacks.count < 4 { pendingYahooCallbacks.append((accepted, Date())) }
                else { showYahooCallbackNotice("Mehrere Yahoo-Rücksprünge warten bereits. Prüfen Sie die offenen Anmeldungen in Outlook und starten Sie weitere erst danach.") }
            } else { handoffYahooCallback(accepted) }
        }
    }

    private func showYahooCallbackNotice(_ message: String) {
        yahooCallbackNotice = message
        status.stringValue = message
    }

    private func handoffYahooCallback(_ callback: URL) {
        guard let paired = browserLink,
              let request = try? YahooNativeCallback.request(callbackURL: callback, pairingURL: paired) else {
            status.stringValue = "Yahoo-Anmeldung nicht zugeordnet. Starten Sie die Anmeldung in Outlook erneut."
            return
        }
        let callbackTicket = backendTicket
        yahooHandoffSession.dataTask(with: request) { [weak self] data, response, error in
            let accepted = error == nil && (response as? HTTPURLResponse)?.statusCode == 200 &&
                response?.url == request.url && (data?.count ?? 0) <= 12_000
            DispatchQueue.main.async {
                guard let self, self.backendTicket === callbackTicket, !self.terminating, !self.restarting else { return }
                if accepted { self.yahooCallbackNotice = nil }
                self.status.stringValue = accepted
                    ? "Yahoo-Anmeldung verarbeitet. Wählen Sie in Outlook „Anmeldung prüfen“."
                    : "Yahoo-Anmeldung nicht eindeutig bestätigt. Prüfen Sie den Stand in Outlook; es wird nichts automatisch wiederholt."
            }
        }.resume()
    }

    private func flushYahooCallbacks() {
        let callbacks = pendingYahooCallbacks
        pendingYahooCallbacks.removeAll()
        for (url, received) in callbacks {
            let age = Date().timeIntervalSince(received)
            if age >= 0 && age < 60 { handoffYahooCallback(url) }
            else { showYahooCallbackNotice("Der Yahoo-Rücksprung ist nicht mehr frisch. Prüfen Sie den Anmeldestand und starten Sie die Anmeldung bei Bedarf erneut.") }
        }
    }


    func applicationDidFinishLaunching(_ notification: Notification) {
        UNUserNotificationCenter.current().delegate = self
        window.title = "Outlook Lokal"
        window.delegate = self
        let bar = NSMenu(), appItem = NSMenuItem(), appMenu = NSMenu(title: "Outlook Lokal")
        bar.addItem(appItem);appItem.submenu=appMenu
        let about = appMenu.addItem(withTitle: "Über Outlook Lokal", action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        about.target = NSApp
        appMenu.addItem(.separator())
        let quit = appMenu.addItem(withTitle: "Beenden", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        quit.target=NSApp;NSApp.mainMenu=bar
        let title = NSTextField(labelWithString: "Outlook Lokal" + ((Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String).map { " · " + $0 } ?? ""))
        title.font = .systemFont(ofSize: 25, weight: .semibold)
        let stop = NSButton(title: "Beenden", target: self, action: #selector(stopApplication))
        openButton.isEnabled = false
        copyLinkButton.isEnabled = false
        let browserButtons = NSStackView(views: [openButton, copyLinkButton])
        browserButtons.spacing = 12
        let buttons = NSStackView(views: [notificationPermissionButton, notificationRefreshButton, notificationTestButton, stop])
        buttons.spacing = 12
        certificateImportButton.isEnabled = false
        certificateManageButton.isEnabled = false
        certificateCancelButton.isEnabled = false
        let certificateButtons = NSStackView(views: [certificateImportButton, certificateManageButton, certificateCancelButton])
        certificateButtons.spacing = 10
        storageEnableButton.isEnabled = false
        let mailModeButtons = NSStackView(views: [nativeMailTestButton, chromeMailModeButton]); mailModeButtons.spacing = 12
        let stack = NSStackView(views: [title, launcherSummary, status, browserButtons, mailModeButtons, mailModeStatus, googleImportButton, googleRemoveButton, certificateButtons, certificateStatus, storageEnableButton, storageStatus, notificationStatus, buttons])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 16
        stack.translatesAutoresizingMaskIntoConstraints = false
        guard let content = window.contentView else { return }
        content.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 24),
            stack.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -24),
            stack.centerYAnchor.constraint(equalTo: content.centerYAnchor),
            launcherSummary.widthAnchor.constraint(equalTo: stack.widthAnchor),
            status.widthAnchor.constraint(equalTo: stack.widthAnchor),
            notificationStatus.widthAnchor.constraint(equalTo: stack.widthAnchor),
            certificateStatus.widthAnchor.constraint(equalTo: stack.widthAnchor),
            storageStatus.widthAnchor.constraint(equalTo: stack.widthAnchor)
        ])
        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        updateMailModeControls(); start()
    }

    func applicationDidBecomeActive(_ notification: Notification) {
        refreshNotificationStatus(retryReminders: true)
    }

    @objc private func importGoogleClient() {
        guard !terminating, !restarting, applicationOwner.current, window.attachedSheet == nil else { return }
        let picker = NSOpenPanel()
        picker.title = "Google-OAuth-Datei auswählen"
        picker.message = "Wählen Sie die JSON-Datei eines Google-OAuth-Clients vom Typ Desktop-App."
        picker.allowedContentTypes = [.json]
        picker.allowsMultipleSelection = false
        picker.canChooseDirectories = false
        picker.beginSheetModal(for: window) { [weak self] result in
            guard let self, !self.terminating, !self.restarting, self.applicationOwner.current, result == .OK, let url = picker.url else { return }
            self.setGoogleConfigurationActionsEnabled(false)
            let resources = Bundle.main.resourceURL.flatMap(NativeCanonicalDirectory.resolve)
            let helper = resources?.appendingPathComponent("Outlook-Schluesselbund")
            let port = self.configuredPort, owner = self.applicationOwner
            self.configurationWork.enter()
            let configurationWork=self.configurationWork
            DispatchQueue.global(qos: .userInitiated).async {
                defer { configurationWork.leave() }
                let message: String
                let detail: String
                let client = try? GoogleDesktopOAuthClient.readDownload(url)
                if let client, let helper, let resources, let port, (try? client.storeInKeychain(using: helper, port: port, admitted: { owner.current && NativeResourcePins.launch(resources: resources).admitted(current: { owner.current }) })) != nil {
                    message = "Google-Anmeldung gespeichert"
                    detail = "Beenden Sie Outlook Lokal und öffnen Sie die App erneut. Falls Sie eine andere Google-Client-ID importiert haben, melden Sie Ihre Google-Konten danach erneut an."
                } else if client == nil {
                    message = "Google-OAuth-Datei konnte nicht gelesen werden"
                    detail = "Wählen Sie eine gültige JSON-Datei eines Google-OAuth-Clients vom Typ Desktop-App."
                } else {
                    message = "Google-Anmeldung konnte nicht gespeichert werden"
                    detail = "Prüfen Sie den Zugriff auf den macOS-Schlüsselbund und versuchen Sie es erneut."
                }
                DispatchQueue.main.async {
                    guard owner.current,!self.terminating,!self.restarting else{return}
                    self.setGoogleConfigurationActionsEnabled(true)
                    let alert = NSAlert()
                    alert.messageText = message
                    alert.informativeText = detail
                    alert.beginSheetModal(for: self.window)
                }
            }
        }
    }

    private func setGoogleConfigurationActionsEnabled(_ enabled: Bool) {
        googleImportButton.isEnabled = enabled && !terminating && !restarting
        googleRemoveButton.isEnabled = enabled && !terminating && !restarting
    }

    @objc private func removeGoogleClient() {
        guard !terminating, !restarting, applicationOwner.current, window.attachedSheet == nil else { return }
        let confirmation = NSAlert()
        confirmation.alertStyle = .warning
        confirmation.messageText = "Lokale Google-Konfiguration entfernen?"
        confirmation.informativeText = "Outlook Lokal entfernt den importierten OAuth-Client aus dem macOS-Schlüsselbund. Gespeicherte Konten bleiben erhalten. Google-Freigaben verwalten Sie separat in Ihrem Google-Konto."
        confirmation.addButton(withTitle: "Abbrechen")
        confirmation.addButton(withTitle: "Entfernen")
        confirmation.beginSheetModal(for: window) { [weak self] result in
            guard let self, !self.terminating, !self.restarting, self.applicationOwner.current, result == .alertSecondButtonReturn else { return }
            self.setGoogleConfigurationActionsEnabled(false)
            let resources = Bundle.main.resourceURL.flatMap(NativeCanonicalDirectory.resolve)
            let helper = resources?.appendingPathComponent("Outlook-Schluesselbund")
            let port = self.configuredPort, owner = self.applicationOwner
            self.configurationWork.enter()
            let configurationWork=self.configurationWork
            DispatchQueue.global(qos: .userInitiated).async {
                defer { configurationWork.leave() }
                let removed = helper.flatMap { helper in port.flatMap { port in resources.flatMap { resources in try? GoogleDesktopOAuthClient.removeFromKeychain(using: helper, port: port, admitted: { owner.current && NativeResourcePins.launch(resources: resources).admitted(current: { owner.current }) }) } } } != nil
                DispatchQueue.main.async {
                    guard owner.current,!self.terminating,!self.restarting else{return}
                    self.setGoogleConfigurationActionsEnabled(true)
                    let alert = NSAlert()
                    if removed {
                        self.status.stringValue = "Google-Konfiguration entfernt. Outlook Lokal neu starten."
                        alert.messageText = "Lokale Google-Konfiguration entfernt"
                        alert.informativeText = "Beenden Sie Outlook Lokal und öffnen Sie die App erneut, damit die Änderung wirksam wird."
                    } else {
                        alert.messageText = "Google-Konfiguration konnte nicht entfernt werden"
                        alert.informativeText = "Prüfen Sie den Zugriff auf den macOS-Schlüsselbund und versuchen Sie es erneut."
                    }
                    alert.beginSheetModal(for: self.window)
                }
            }
        }
    }

    @MainActor private func refreshNotificationStatus(retryReminders: Bool = false) {
        guard !terminating else { return }
        notificationSetup.refresh()
    }

    @MainActor @objc private func requestNotificationPermission() {
        guard !terminating else { return }
        notificationSetup.requestPermission()
    }

    @MainActor @objc private func checkNotificationPermission() {
        refreshNotificationStatus(retryReminders: true)
    }

    private func retryRemindersAfterPermissionChange() {
        guard remindersAwaitingPermission, let snapshot = latestReminders, snapshot.enabled else { return }
        remindersAwaitingPermission = false
        nextReminders = snapshot
        applyNextReminders()
    }

    @MainActor @objc private func sendTestNotification() {
        guard !terminating else { return }
        notificationSetup.test()
    }

    @MainActor private func updateStorageControls() {
        storageEnableButton.isEnabled = storageBuildSupported && applicationOwner.current && !terminating && !restarting && !nativeMailTestMode &&
            !storageConnected && server != nil && backendTicket?.current == true && storageSetup?.isBusy != true
        updateMailModeControls()
    }

    @MainActor private func configureStorageSetup(resources: URL, port: Int) {
        guard storageBuildSupported, storageSetup == nil else { return }
        let tracking = storageWork
        storageSetup = NativeStorageSetupController(window: window, capture: { [weak self] in
            guard let self else {
                return NativeStorageSetupFactories(makeChoice: { throw StorageFailure("setup-retired", "Die Anwendung ist nicht mehr geöffnet.") }, willCommit: { _ in false }, onService: { _, service in
                    tracking.enter(); service.whenDrained { tracking.leave() }
                    DispatchQueue.global(qos: .utility).async { service.retire() }
                })
            }
            return self.captureStorageSetup(resources: resources, port: port)
        }, status: { [weak self] message in
            guard let self, !self.terminating, !self.restarting else { return }
            self.storageStatus.stringValue = message
        }, busy: { [weak self] _ in self?.updateStorageControls() })
    }

    @MainActor private func captureStorageSetup(resources: URL, port: Int) -> NativeStorageSetupFactories {
        let owner = applicationOwner, tracking = storageWork
        guard let host = server, let ticket = backendTicket, ticket.current, !terminating, !restarting, !nativeMailTestMode else {
            return NativeStorageSetupFactories(makeChoice: { throw StorageFailure("setup-retired", "Die lokale Verbindung ist nicht mehr verfügbar.") }, willCommit: { _ in false }, onService: { _, service in
                tracking.enter(); service.whenDrained { tracking.leave() }
                DispatchQueue.global(qos: .utility).async { service.retire() }
            })
        }
        let lifetime = backendLifetime, privateWork = DispatchGroup(), generation = UUID()
        let oldBrowserLink = browserLink
        let backend = NativeStorageLegacyBackend(lifetime: lifetime, process: host.process, privateWork: privateWork,
            configuration: configurationWork, signing: signingWork, storage: backendStorageWork)
        return NativeStorageSetupFactories(makeChoice: {
            let specification = NativeResourcePins.launch(resources: resources)
            let admission = try NativeStorageResourceAdmission.prepare(specification: specification, cancelled: { !owner.current })
            do { return .new(try NativeStorageHostService.offerSetup(port: port, admitted: { admission.current })) }
            catch let error as StorageFailure where error.code == "setup-container-exists" {
                return .legacy(try NativeStorageHostService.offerLegacyAdoption(port: port, backend: backend, host: host, admitted: { admission.current }))
            }
        }, willCommit: { [weak self] kind in
            guard let self, self.applicationOwner.current, !self.terminating, !self.restarting,
                  self.server === host, self.backendTicket === ticket, self.backendLifetime === lifetime,
                  ticket.current, host.isRunning, self.pendingStorageService == nil else { return false }
            guard kind == .legacy else { return true }
            self.launcherLifecycleDisplay()
            self.restarting = true; self.restartGeneration = generation
            self.certificates?.retire()
            privateWork.enter()
            if let certificates = self.certificates { certificates.whenWorkDrained { privateWork.leave() } } else { privateWork.leave() }
            self.openButton.isEnabled = false; self.copyLinkButton.isEnabled = false; self.browserLink = nil
            self.certificateImportButton.isEnabled = false; self.certificateManageButton.isEnabled = false; self.certificateCancelButton.isEnabled = false
            self.setGoogleConfigurationActionsEnabled(false); self.updateStorageControls()
            self.storageStatus.stringValue = "Vorhandene Ablage wird übernommen. Der Mailbetrieb wird dafür kurz angehalten …"
            return true
        }, onService: { [weak self] kind, service in
            // Register the real service before ANY weak-owner or stale check.
            tracking.enter(); service.whenDrained { tracking.leave() }
            guard let self, self.applicationOwner.current, !self.terminating,
                  self.server === host, self.backendTicket === ticket, self.backendLifetime === lifetime,
                  self.pendingStorageService == nil else {
                DispatchQueue.global(qos: .utility).async { service.retire() }; return
            }
            if kind == .legacy {
                guard self.restarting, self.restartGeneration == generation else {
                    DispatchQueue.global(qos: .utility).async { service.retire() }; return
                }
                self.pendingStorageService = service
                // Only the actual typed legacy commit can reach this branch.
                // Its old process and all four old groups have already drained.
                self.startAfterStorageDrain(service, generation: generation)
            } else {
                guard !self.restarting, ticket.current else {
                    DispatchQueue.global(qos: .utility).async { service.retire() }; return
                }
                self.pendingStorageService = service
                self.restartWithStorage(service)
            }
        }, settled: { [weak self] kind, result in
            guard kind == .legacy, let self, self.applicationOwner.current, !self.terminating, self.restarting,
                  self.restartGeneration == generation, self.server === host,
                  self.backendTicket === ticket, self.backendLifetime === lifetime else { return }
            switch result {
            case .success:
                self.storageStatus.stringValue = "Ablage übernommen. Die Verbindung wird geöffnet; falls sie nicht startet, Outlook Lokal bitte neu öffnen."
            case .failure:
                guard host.isRunning, ticket.current else {
                    self.storageStatus.stringValue = "Die Übernahme konnte nicht sicher geöffnet werden. Vorhandene Daten bleiben erhalten. Bitte Outlook Lokal beenden und erneut öffnen."
                    return
                }
                // Reentrant cancellation BEFORE the typed worker starts never
                // stops the old backend. Wait for the retired private UI work
                // before constructing a fresh certificate facade for that host.
                privateWork.notify(queue: .main) { [weak self] in
                    guard let self, self.applicationOwner.current, !self.terminating, self.restarting,
                          self.restartGeneration == generation, self.server === host,
                          self.backendTicket === ticket, self.backendLifetime === lifetime,
                          host.isRunning, ticket.current else { return }
                    self.restarting = false; self.restartGeneration = nil
                    self.browserLink = oldBrowserLink
                    self.openButton.isEnabled = oldBrowserLink != nil; self.copyLinkButton.isEnabled = oldBrowserLink != nil
                    self.certificates = nil; self.identityEstablishStarted = false
                    self.establishNativeAccounts(); self.setGoogleConfigurationActionsEnabled(true)
                    self.storageStatus.stringValue = "Übernahme abgebrochen. Der bisherige Mailbetrieb bleibt verfügbar."
                    self.updateStorageControls()
                }
            }
        })
    }

    @MainActor @objc private func enableStorage() {
        guard storageEnableButton.isEnabled, !terminating, !restarting else { return }
        storageSetup?.enable(nil)
        updateStorageControls()
    }

    @MainActor private func discardPendingStorage() {
        let service = pendingStorageService
        pendingStorageService = nil
        if let service { DispatchQueue.global(qos: .utility).async { service.retire() } }
    }

    @MainActor private func restartWithStorage(_ service: NativeStorageHostService) {
        guard !terminating, !restarting, pendingStorageService === service else { return }
        if nativeMailWindow != nil { closeNativeMailWindow { [weak self] success in guard let self, success else { return }; self.restartWithStorage(service) }; return }
        launcherLifecycleDisplay()
        restarting = true
        let generation = UUID(); restartGeneration = generation
        let lifetime = backendLifetime, oldStorage = backendStorageWork, signing = signingWork, configuration = configurationWork
        lifetime.requestQuit()
        certificates?.retire()
        openButton.isEnabled = false; copyLinkButton.isEnabled = false; browserLink = nil
        certificateImportButton.isEnabled = false; certificateManageButton.isEnabled = false; certificateCancelButton.isEnabled = false
        setGoogleConfigurationActionsEnabled(false); updateStorageControls()
        storageStatus.stringValue = "Ablage eingerichtet. Die lokale Verbindung wird neu gestartet …"
        let privateWork = DispatchGroup(); privateWork.enter()
        if let certificates { certificates.whenWorkDrained { privateWork.leave() } } else { privateWork.leave() }
        let restart = restartWork
        restart.enter()
        DispatchQueue.global(qos: .utility).async { [weak self] in
            defer { restart.leave() }
            let deadline = DispatchTime.now() + 10
            let outcome = NativeStorageRestartDrain.wait(lifetime: lifetime, privateWork: privateWork,
                configuration: configuration, signing: signing, storage: oldStorage, deadline: deadline, grace: 2)
            DispatchQueue.main.async {
                guard let self, !self.terminating, self.restarting, self.restartGeneration == generation,
                      self.pendingStorageService === service else { return }
                guard outcome.complete else {
                    self.restarting = false; self.restartGeneration = nil
                    self.discardPendingStorage()
                    self.storageStatus.stringValue = "Der Neustart ist noch nicht sicher bestätigt. Bitte Outlook Lokal beenden und erneut öffnen."
                    self.updateStorageControls(); return
                }
                self.startAfterStorageDrain(service, generation: generation)
            }
        }
    }

    @MainActor private func startAfterStorageDrain(_ service: NativeStorageHostService, generation: UUID) {
        guard !terminating, restarting, restartGeneration == generation, pendingStorageService === service else { return }
        restarting = false; restartGeneration = nil
        self.server = nil; self.serverInput = nil; self.certificates = nil
        self.backendTicket = nil; self.backendLifetime = NativeBackendLifetime()
        self.identityEstablishStarted = false; self.storageConnected = false
        self.buffer.removeAll(); self.errorBuffer.removeAll(); self.serverStartFailure = nil
        self.pendingYahooCallbacks.removeAll(); self.yahooCallbackNotice = nil
        self.certificateStatus.stringValue = "Private Zertifikate werden nach dem Neustart verbunden."
        self.status.stringValue = "Outlook wird mit der lokalen Ablage gestartet …"
        self.setGoogleConfigurationActionsEnabled(true)
        self.start(storageService: service)
    }

    // A UI observer only. None of these methods starts, stops or authorizes a backend.
    private func retireLauncherStartWatch() {
        launcherStatusGeneration = UUID()
        launcherStatusTasks.forEach { $0.cancel() }
        launcherStatusTasks.removeAll()
    }
    private func renderLauncherStartStatus() {
        launcherSummary.stringValue = launcherStatusProjection.text()
    }
    private func beginLauncherStartWatch(_ ticket: NativeBackendLaunch) {
        retireLauncherStartWatch()
        launcherStatusProjection = LauncherStartStatusProjection(service: .preparing, pairing: .waiting)
        // Transfer only known startup placeholders; never clear a concrete error or action.
        if ["Outlook wird gestartet …", "Outlook wird mit der lokalen Ablage gestartet …", "Die lokale Verbindung wird neu gestartet …"].contains(status.stringValue) {
            status.stringValue = "Lass diese App während der Nutzung geöffnet."
        }
        renderLauncherStartStatus()
        let generation = launcherStatusGeneration
        let began = DispatchTime.now()
        for seconds in [15, 30] {
            let task = DispatchWorkItem { [weak self] in
                guard let self, self.launcherStatusGeneration == generation,
                      self.backendTicket === ticket, ticket.current, !self.terminating, !self.restarting else { return }
                self.launcherStatusProjection.deadline(seconds)
                self.renderLauncherStartStatus()
            }
            launcherStatusTasks.append(task)
            DispatchQueue.main.asyncAfter(deadline: began + .seconds(seconds), execute: task)
        }
    }
    private func launcherProcessInstalled(_ ticket: NativeBackendLaunch) {
        guard backendTicket === ticket, ticket.current, !terminating, !restarting else { return }
        launcherStatusProjection.installed()
        renderLauncherStartStatus()
    }
    private func launcherStartRejected() {
        retireLauncherStartWatch()
        // A refused attempt is not evidence that an already reported service died.
        if launcherStatusProjection.service != .reported {
            launcherStatusProjection.service = .failed; launcherStatusProjection.pairing = .unavailable
        }
        renderLauncherStartStatus()
    }
    private func launcherStartFailure(_ ticket: NativeBackendLaunch) {
        guard backendTicket === ticket, ticket.current, !terminating, !restarting else { return }
        retireLauncherStartWatch()
        launcherStatusProjection.service = .failed; launcherStatusProjection.pairing = .unavailable
        renderLauncherStartStatus()
    }
    private func launcherLinkReported() {
        guard let ticket = backendTicket, ticket.current, !terminating, !restarting else { return }
        retireLauncherStartWatch()
        launcherStatusProjection.service = .reported; launcherStatusProjection.pairing = .link
        renderLauncherStartStatus()
    }
    private func launcherBackendEnded(_ ticket: NativeBackendLaunch) {
        guard backendTicket === ticket else { return }
        retireLauncherStartWatch()
        launcherStatusProjection.service = .ended; launcherStatusProjection.pairing = .unavailable
        renderLauncherStartStatus()
    }
    private func launcherLifecycleDisplay() {
        retireLauncherStartWatch()
        launcherStatusProjection.service = .transition; launcherStatusProjection.pairing = .unavailable
        renderLauncherStartStatus()
    }

    @MainActor private func start(storageService suppliedStorage: NativeStorageHostService? = nil) {
        guard let raw = Bundle.main.resourceURL, let resources = NativeCanonicalDirectory.resolve(raw), let port = configuredPort else {
            if let suppliedStorage { DispatchQueue.global(qos: .utility).async { suppliedStorage.retire() } }
            pendingStorageService = nil; launcherStartRejected(); status.stringValue = "Programmdateien oder lokaler Port sind ungültig."; return
        }
        let specification: NativeIdentityLaunchSpecification
        if nativeMailTestMode {
            guard let profile = profileSpecification(resources: resources) else {
                if let suppliedStorage { DispatchQueue.global(qos: .utility).async { suppliedStorage.retire() } }
                pendingStorageService = nil; launcherStartRejected(); status.stringValue = "Der Native-Testmodus benötigt macOS 14 und ein vollständig geprüftes Paket. Die Browserablage wurde nicht aktiviert."; return
            }
            specification = profile
        } else { specification = NativeResourcePins.launch(resources: resources) }
        guard let ticket = backendLifetime.beginLaunch() else {
            if let suppliedStorage { DispatchQueue.global(qos: .utility).async { suppliedStorage.retire() } }
            pendingStorageService = nil; launcherStartRejected(); status.stringValue = "Die lokale Verbindung kann noch nicht neu gestartet werden."; return
        }
        backendSpecification = specification
        storageBuildSupported = specification.storage
        configureStorageSetup(resources: resources, port: port)
        backendStorageWork = DispatchGroup()
        let storageDrain = NativeSigningLaunchDrain(group: storageWork)
        let perBackendStorageDrain = NativeSigningLaunchDrain(group: backendStorageWork)
        // Enter launch tracking before handing a pending service to the worker.
        if pendingStorageService === suppliedStorage { pendingStorageService = nil }
        backendTicket = ticket
        beginLauncherStartWatch(ticket)
        let architecture = NativeResourcePins.architecture()
        let runtime = resources.appendingPathComponent("runtime/" + architecture).path
        let pythonRuntime = runtime + "/python/bin"
        var environment = ProcessInfo.processInfo.environment.filter { key, _ in
            !["NODE_OPTIONS", "NODE_PATH", "LD_PRELOAD"].contains(key) && !key.hasPrefix("DYLD_")
        }
        let paths = [runtime, pythonRuntime, "/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"] +
            (environment["PATH"] ?? "").split(separator: ":").map(String.init)
        environment["PATH"] = paths.joined(separator: ":")
        let python = paths.lazy.map { URL(fileURLWithPath:$0).appendingPathComponent("python3") }
            .first { FileManager.default.isExecutableFile(atPath:$0.path) }
        if let python = python { environment["OUTLOOK_PYTHON"] = python.path }
        environment["OUTLOOK_NATIVE_YAHOO_CALLBACK"] = "1"
        environment["OUTLOOK_NATIVE_REMINDERS"] = "1"
        environment["OUTLOOK_NATIVE_REMINDER_REPLIES"] = "1"
        let launchEnvironment = environment, pythonPresent = python != nil
        let signingDrain=NativeSigningLaunchDrain(group:signingWork)
        let protectionDrain=NativeSigningLaunchDrain(group:signingWork)
        DispatchQueue.global(qos:.userInitiated).async { [weak self] in
            defer { ticket.complete();signingDrain.completeLaunch();protectionDrain.completeLaunch();storageDrain.completeLaunch();perBackendStorageDrain.completeLaunch() }
            let result = Result { () throws -> (NativeIdentityHost, Bool, String) in
                var storage = suppliedStorage
                var storageMessage = specification.storage
                    ? "Die Ablage ist noch nicht verbunden. Du kannst sie hier ausdrücklich einrichten."
                    : "Erweiterte E-Mail-Ordner sind in diesem Paket noch nicht aktiviert."
                if specification.storage && storage == nil {
                    let admission = try NativeStorageResourceAdmission.prepare(specification: specification, cancelled: { !ticket.current })
                    // Only the guarded completed receipt can open an existing
                    // container. Errors never fall back to a raw kernel/adopt.
                    do { storage = try NativeStorageHostService.openExisting(port: port, admitted: { admission.current }) }
                    catch { storageMessage = "Die lokale Ablage ist nicht geöffnet. Vorhandene Daten bleiben erhalten; bitte den Einrichtungsstatus prüfen." }
                }
                let host = try NativeIdentityHost.launch(specification:specification,
                    environment:launchEnvironment,cancelled:{!ticket.current},
                    signingPresenter:{[weak self] offer,reply in
                        DispatchQueue.main.async {
                            guard let self=self,self.backendTicket===ticket,ticket.current,!self.terminating,
                                  let certificates=self.certificates else{reply(nil);return}
                            certificates.presentComposeSignature(offer,complete:reply)
                        }
                    },observedSigningDrain:{signingDrain.observe($0)},storageService:storage,
                    observedStorageDrain:{ registration in storageDrain.observe(registration);perBackendStorageDrain.observe(registration) },
                    protectionPresenter:{[weak self] offer,reply in
                        DispatchQueue.main.async {
                            guard let self=self,self.backendTicket===ticket,ticket.current,!self.terminating,!self.restarting,
                                  let certificates=self.certificates else{reply(nil);return}
                            certificates.presentProtection(offer,complete:reply)
                        }
                    },observedProtectionDrain:{protectionDrain.observe($0)},
                    observed:{ticket.observed($0)},exited:{raw in
                        ticket.exited(raw)
                        DispatchQueue.main.async { self?.backendEnded(ticket) }
                    })
                return (host, storage != nil, storage != nil ? "Geschützte lokale Ablage mit der App verbunden." : storageMessage)
            }
            // Installation must never race the launch group's completion.
            ticket.complete()
            DispatchQueue.main.async {
                guard let self=self else { return }
                switch result {
                case .failure:
                    if ticket.current && !self.terminating { self.launcherStartFailure(ticket); self.status.stringValue = "Der lokale Server konnte nicht sicher gestartet werden. Verwende das vollständige macOS-Paket." }
                    self.updateStorageControls()
                case .success(let result):
                    let (host, storageConnected, storageMessage) = result
                    guard self.backendTicket === ticket, self.backendLifetime.install(ticket,process:host.process),!self.terminating else { return }
                    self.server=host;self.serverInput=host.process.standardInput
                    self.launcherProcessInstalled(ticket)
                    self.storageConnected = storageConnected; self.storageStatus.stringValue = storageMessage
                    self.updateStorageControls()
                    host.process.standardOutput.readabilityHandler={ [weak self] handle in
                        let data=handle.availableData
                        if data.isEmpty {handle.readabilityHandler=nil;return}
                        DispatchQueue.main.async {
                            guard let self=self,self.backendTicket===ticket,ticket.current,!self.terminating,!self.restarting else{return}
                            self.readOutput(data,pythonPresent:pythonPresent)
                        }
                    }
                    host.process.standardError.readabilityHandler={ [weak self] handle in
                        let data=handle.availableData
                        if data.isEmpty {handle.readabilityHandler=nil;return}
                        DispatchQueue.main.async {
                            guard let self=self,self.backendTicket===ticket,ticket.current,!self.terminating,!self.restarting else{return}
                            self.readErrorOutput(data)
                        }
                    }
                }
            }
        }
    }

    @MainActor private func backendEnded(_ ticket:NativeBackendLaunch) {
        guard backendTicket===ticket else{return}
        launcherBackendEnded(ticket)
        certificates?.retire()
        certificateImportButton.isEnabled=false;certificateManageButton.isEnabled=false;certificateCancelButton.isEnabled=false
        openButton.isEnabled=false;copyLinkButton.isEnabled=false;browserLink=nil;serverInput=nil
        pendingYahooCallbacks.removeAll()
        storageConnected = false
        updateStorageControls()
        if !terminating && !restarting { status.stringValue=serverStartFailure ?? "Der lokale Server ist beendet. Starte Outlook Lokal erneut." }
    }

    private func readErrorOutput(_ data:Data) {
        errorBuffer.append(data)
        while let newline=errorBuffer.firstIndex(of:10) {
            let line=String(decoding:errorBuffer.prefix(upTo:newline),as:UTF8.self)
            errorBuffer.removeSubrange(...newline)
            if line.hasPrefix("Der lokale Port ") || line.hasPrefix("Lokaler Server konnte nicht starten (") || line.hasPrefix("Die native Kontenanbindung konnte nicht gestartet werden.") {
                if !line.hasPrefix("Die native Kontenanbindung konnte nicht gestartet werden."), let ticket = backendTicket { launcherStartFailure(ticket) }
                serverStartFailure=line;status.stringValue=line
            }
        }
        if errorBuffer.count>131072 {errorBuffer.removeAll()}
    }

    private func establishNativeAccounts() {
        guard !identityEstablishStarted,!terminating,!restarting,let host=server,let ticket=backendTicket else{return}
        identityEstablishStarted=true
        DispatchQueue.global(qos:.userInitiated).async {
            let established=host.accountsIfEstablished != nil || (try? host.establishAccounts()) != nil
            DispatchQueue.main.async {
                guard self.backendTicket===ticket,ticket.current,!self.terminating else{return}
                guard established,host.accountsIfEstablished != nil,
                      let raw=Bundle.main.resourceURL,let resources=NativeCanonicalDirectory.resolve(raw),let port=self.configuredPort,
                      let support=FileManager.default.urls(for:.applicationSupportDirectory,in:.userDomainMask).first else {
                    self.certificateStatus.stringValue="Private Kontenanbindung nicht verfügbar. Outlook Lokal neu starten."
                    return
                }
                let specification=NativeResourcePins.launch(resources:resources)
                if specification.protection {
                    guard let pfx=NativeProtectionHostResources.runtime(specification,.pfx),
                          let verify=NativeProtectionHostResources.runtime(specification,.verification),
                          let policy=NativeProtectionHostResources.runtime(specification,.recipient),
                          !specification.legacyRead || NativeProtectionHostResources.runtime(specification,.legacy) != nil else {
                        self.certificateStatus.stringValue="Die private Verschlüsselung ist in diesem Paket nicht vollständig verfügbar."
                        return
                    }
                    self.certificates=NativeLauncherProtectionFacade(window:self.window,host:host,
                        pfxRuntime:pfx,verificationRuntime:verify,recipientPolicyRuntime:policy,
                        legacyReadRuntime:specification.legacyRead ? NativeProtectionHostResources.runtime(specification,.legacy):nil,
                        makeStore:{current in try NativePrivateIdentityDirectory.prepare(applicationSupport:support,port:port,current:current)},
                        status:{ [weak self] message in guard let self, self.backendTicket === ticket, !self.restarting, !self.terminating else { return }; self.certificateStatus.stringValue=message },
                    busyChanged:{ [weak self] busy in
                        guard let self=self, self.backendTicket === ticket, !self.restarting else{return}
                        self.certificateImportButton.isEnabled = !busy && !self.terminating
                        self.certificateManageButton.isEnabled = !busy && !self.terminating
                        self.certificateCancelButton.isEnabled = busy && !self.terminating
                    })
                } else {
                self.certificates=NativeLauncherCertificates(window:self.window,host:host,
                    runtime:NativeResourcePins.smime(resources:resources),verificationRuntime:NativeResourcePins.smimeVerify(resources:resources),
                    makeStore:{current in try NativePrivateIdentityDirectory.prepare(applicationSupport:support,port:port,current:current)},
                    status:{ [weak self] message in guard let self, self.backendTicket === ticket, !self.restarting, !self.terminating else { return }; self.certificateStatus.stringValue=message },
                    busyChanged:{ [weak self] busy in
                        guard let self=self, self.backendTicket === ticket, !self.restarting else{return}
                        self.certificateImportButton.isEnabled = !busy && !self.terminating
                        self.certificateManageButton.isEnabled = !busy && !self.terminating
                        self.certificateCancelButton.isEnabled = busy && !self.terminating
                    })
                }
                self.certificateImportButton.isEnabled=true;self.certificateManageButton.isEnabled=true
                self.certificateStatus.stringValue="Private Zertifikate bleiben auf diesem Mac."
                if self.nativeMailTestMode, #available(macOS 14.0, *) { self.openNativeMailTestWindow() }
            }
        }
    }
    @MainActor @objc private func importCertificate(){guard !terminating,!restarting else{return};certificates?.importCertificate()}
    @MainActor @objc private func manageCertificates(){guard !terminating,!restarting else{return};certificates?.manageCertificates()}
    @MainActor @objc private func cancelCertificate(){certificates?.cancel()}

    private func readOutput(_ data: Data, pythonPresent: Bool) {
        buffer.append(data)
        while let newline = buffer.firstIndex(of: 10) {
            let line = String(decoding: buffer.prefix(upTo: newline), as: UTF8.self)
            buffer.removeSubrange(...newline)
            let prefix = "Outlook im Browser koppeln: "
            let reminderPrefix = "Outlook native reminders: "
            if line.hasPrefix("Der lokale Port ") || line.hasPrefix("Lokaler Server konnte nicht starten (") {
                if let ticket = backendTicket { launcherStartFailure(ticket) }
                serverStartFailure = line
                status.stringValue = line
                continue
            }
            if line.hasPrefix(reminderPrefix),
               let snapshot = try? JSONDecoder().decode(ReminderSnapshot.self, from: Data(line.dropFirst(reminderPrefix.count).utf8)) {
                latestReminders = snapshot
                if let superseded = nextReminders { replyToReminders(superseded) }
                nextReminders = snapshot
                applyNextReminders()
            }
            if line.hasPrefix(prefix),
               let url = URL(string: String(line.dropFirst(prefix.count))),
               url.scheme == "http", url.host == "127.0.0.1", url.port == configuredPort {
                establishNativeAccounts()
                browserLink = url
                launcherLinkReported()
                flushYahooCallbacks()
                openButton.isEnabled = true
                copyLinkButton.isEnabled = true
                status.stringValue = pythonPresent
                    ? "Lass diese App während der Nutzung geöffnet. Kopplung und Konten im Outlook-Fenster prüfen."
                    : "Keine ausführbare Python-3-Datei gefunden. Kopplung und Kontostatus im Outlook-Fenster prüfen."
                if let notice = yahooCallbackNotice { status.stringValue = notice }
                openBrowser()
            }
        }
        if buffer.count > 131072 { buffer.removeAll() }
    }

    private func applyNextReminders() {
        guard !applyingReminders, let snapshot = nextReminders else { return }
        nextReminders = nil
        applyingReminders = true
        let center = UNUserNotificationCenter.current()
        let cleared = Set(snapshot.clearedIds ?? [])
        if !cleared.isEmpty {
            center.removeDeliveredNotifications(withIdentifiers: Array(cleared))
            let scheduled = Set(snapshot.reminders.map(\.id))
            center.removePendingNotificationRequests(withIdentifiers: Array(cleared.subtracting(scheduled)))
        }
        if !snapshot.enabled {
            remindersAwaitingPermission = false
            center.removeAllPendingNotificationRequests()
            replyToReminders(snapshot)
            finishReminders()
            return
        }
        center.requestAuthorization(options: [.alert, .sound]) { [weak self] allowed, _ in
            center.getPendingNotificationRequests { pending in
                DispatchQueue.main.async {
                    guard let self else { return }
                    self.remindersAwaitingPermission = !allowed
                    self.refreshNotificationStatus()
                    guard allowed, self.nextReminders == nil else {
                        self.replyToReminders(snapshot)
                        self.finishReminders()
                        return
                    }
                    let existing = Dictionary(uniqueKeysWithValues: pending.map { ($0.identifier, $0) })
                    let desired = Set(snapshot.reminders.filter(\.validTarget).map(\.id))
                    let now = Date().timeIntervalSince1970 * 1000
                    let removed = pending.filter {
                        nativeReminderShouldRemovePending(identifier: $0.identifier,
                            at: $0.content.userInfo["at"] as? Double ?? 0,
                            kind: $0.content.userInfo["kind"] as? String, now: now, desired: desired,
                            preserveDav: snapshot.preserveDavPending == true)
                    }
                    center.removePendingNotificationRequests(withIdentifiers: removed.map(\.identifier))
                    let scheduling = DispatchGroup()
                    var accepted: [String] = []
                    for reminder in snapshot.reminders where reminder.at > now && reminder.validTarget {
                        let expectedInfo = nativeReminderUserInfo(reminder)
                        if let previous = existing[reminder.id], previous.content.title == reminder.title,
                           previous.content.userInfo["at"] as? Double == reminder.at,
                           previous.content.userInfo["itemId"] as? String == reminder.itemId,
                           previous.content.userInfo["day"] as? String == reminder.day,
                           previous.content.userInfo["kind"] as? String == expectedInfo["kind"] as? String,
                           previous.content.userInfo["davToken"] as? String == reminder.davToken {
                            accepted.append(reminder.id)
                            continue
                        }
                        let content = UNMutableNotificationContent()
                        content.title = reminder.title
                        content.body = reminder.kind == "task" ? "Aufgabenerinnerung" : "Kalendererinnerung"
                        content.sound = .default
                        content.userInfo = expectedInfo
                        let trigger = UNTimeIntervalNotificationTrigger(timeInterval: max(0.1, (reminder.at - now) / 1000), repeats: false)
                        scheduling.enter()
                        center.add(UNNotificationRequest(identifier: reminder.id, content: content, trigger: trigger)) { error in
                            DispatchQueue.main.async {
                                if error == nil {
                                    accepted.append(reminder.id)
                                } else {
                                    self.notificationStatus.stringValue = "Eine macOS-Erinnerung konnte nicht geplant werden."
                                }
                                scheduling.leave()
                            }
                        }
                    }
                    scheduling.notify(queue: .main) {
                        self.replyToReminders(snapshot, acceptedIds: accepted)
                        self.finishReminders()
                    }
                }
            }
        }
    }

    private func replyToReminders(_ snapshot: ReminderSnapshot, acceptedIds: [String] = []) {
        guard let requestId = snapshot.requestId, let serverInput, server?.isRunning == true,
              var reply = try? JSONSerialization.data(withJSONObject: ["requestId": requestId, "acceptedIds": acceptedIds]) else { return }
        reply.append(10)
        try? serverInput.write(contentsOf: reply)
    }

    private func finishReminders() {
        applyingReminders = false
        applyNextReminders()
    }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification,
                                withCompletionHandler completion: @escaping (UNNotificationPresentationOptions) -> Void) {
        completion([.banner, .list, .sound])
    }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
                                withCompletionHandler completion: @escaping () -> Void) {
        let info = response.notification.request.content.userInfo
        let destination = nativeReminderDestination(info)
        DispatchQueue.main.async { [weak self] in
            self?.reminderDestination = destination
            self?.openBrowser()
            completion()
        }
    }

    @objc private func openBrowser() {
        if mailModeTransition != nil { mailModeOpenDeferred = true; return }
        if nativeMailTestMode { if #available(macOS 14.0, *) { openNativeMailTestWindow() }; return }
        guard let browserLink else { return }
        guard var url = BrowserStartDocumentURL.make(browserLink) else {
            status.stringValue = "Der Browserlink konnte nicht vorbereitet werden."
            return
        }
        if let destination = reminderDestination,
           var components = URLComponents(url: url, resolvingAgainstBaseURL: false) {
            var parameters = URLComponents()
            parameters.queryItems = destination
            if let encoded = parameters.percentEncodedQuery, let fragment = components.percentEncodedFragment {
                components.percentEncodedFragment = fragment + "&" + encoded.replacingOccurrences(of: "+", with: "%2B")
                url = components.url ?? browserLink
            }
        }
        if NSWorkspace.shared.open(url) {
            launcherStatusProjection.pairing = .requested; renderLauncherStartStatus()
            reminderDestination = nil
        } else {
            launcherStatusProjection.pairing = .openFailed; renderLauncherStartStatus()
            status.stringValue = "Der Browser konnte nicht geöffnet werden. Kopiere den Kopplungslink und füge ihn im Browser ein."
        }
    }

    @objc private func copyBrowserLink() {
        guard let browserLink, server?.isRunning == true else { return }
        let linkToCopy: URL
        if nativeMailTestMode { linkToCopy = browserLink }
        else {
            guard let documentURL = BrowserStartDocumentURL.make(browserLink) else {
                status.stringValue = "Der Browserlink konnte nicht vorbereitet werden."
                return
            }
            linkToCopy = documentURL
        }
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        status.stringValue = pasteboard.setString(linkToCopy.absoluteString, forType: .string)
            ? "Kopplungslink kopiert. Füge ihn in die Adresszeile deines Browsers ein."
            : "Der Kopplungslink konnte nicht kopiert werden."
    }

    @objc private func stopApplication() { NSApp.terminate(nil) }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    func windowShouldClose(_ sender:NSWindow)->Bool {NSApp.terminate(nil);return false}

    func applicationShouldTerminate(_ sender:NSApplication)->NSApplication.TerminateReply {
        if mailModeTransition != nil { mailModeTransition = nil; mailModeOpenDeferred = false; updateMailModeControls() }
        if nativeQuitClosePending { return .terminateLater }
        if nativeMailWindow != nil {
            nativeQuitClosePending = true
            closeNativeMailWindow { [weak self] success in
                guard let self else { sender.reply(toApplicationShouldTerminate: false); return }
                self.nativeQuitClosePending = false
                guard success else { sender.reply(toApplicationShouldTerminate: false); return }
                let result = self.terminateBackendAfterMailCleanup(sender)
                if result == .terminateCancel { sender.reply(toApplicationShouldTerminate: false) }
                else if result == .terminateNow { sender.reply(toApplicationShouldTerminate: true) }
            }
            return .terminateLater
        }
        return terminateBackendAfterMailCleanup(sender)
    }
    private func terminateBackendAfterMailCleanup(_ sender:NSApplication)->NSApplication.TerminateReply {
        guard !terminating else{return .terminateLater}
        launcherLifecycleDisplay()
        terminating=true;applicationOwner.retire();backendLifetime.requestQuit()
        restarting=false;restartGeneration=nil;storageSetup?.retire();discardPendingStorage();updateStorageControls()
        certificateImportButton.isEnabled=false;certificateManageButton.isEnabled=false;certificateCancelButton.isEnabled=false
        openButton.isEnabled=false;copyLinkButton.isEnabled=false
        certificates?.retire()
        status.stringValue="Outlook wird beendet …"
        let drained=DispatchGroup();drained.enter()
        if let certificates=certificates {certificates.whenWorkDrained{drained.leave()}} else {drained.leave()}
        let lifetime=backendLifetime, configuration=configurationWork,signing=signingWork,storage=storageWork,restart=restartWork
        let setupDrained=DispatchGroup();setupDrained.enter()
        if let storageSetup { _ = storageSetup.whenDrained({setupDrained.leave()}) } else {setupDrained.leave()}
        DispatchQueue.global(qos:.utility).async {
            let deadline=DispatchTime.now()+10
            let privateWorkDone=drained.wait(timeout:deadline) == .success
            let configurationDone=configuration.wait(timeout:deadline) == .success
            let restartDone=restart.wait(timeout:deadline) == .success
            let result=lifetime.waitForQuit(deadline:deadline,grace:2)
            let signingDone=signing.wait(timeout:deadline) == .success
            let storageDone=storage.wait(timeout:deadline) == .success
            let setupDone=setupDrained.wait(timeout:deadline) == .success
            DispatchQueue.main.async {
                if privateWorkDone && configurationDone && signingDone && storageDone && setupDone && restartDone && result == .reaped {sender.reply(toApplicationShouldTerminate:true)}
                else {
                    self.terminating=false
                    self.status.stringValue="Beendigung noch nicht bestätigt. Bitte erneut Beenden wählen."
                    sender.reply(toApplicationShouldTerminate:false)
                }
            }
        }
        return .terminateLater
    }

    func applicationWillTerminate(_ notification: Notification) {
        notificationSetup.retire()
        storageSetup?.retire();discardPendingStorage()
        applicationOwner.retire();backendLifetime.requestQuit();certificates?.retire()
        yahooHandoffSession.invalidateAndCancel();pendingYahooCallbacks.removeAll()
    }

}

let app = NSApplication.shared
// Process entry is the main thread; establish the checked MainActor context.
precondition(Thread.isMainThread)
let delegate = MainActor.assumeIsolated { Launcher() }
app.delegate = delegate
app.setActivationPolicy(.regular)
app.run()
