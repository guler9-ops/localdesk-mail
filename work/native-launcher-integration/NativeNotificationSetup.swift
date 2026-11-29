import Foundation
import UserNotifications

enum NativeNotificationPermission: Sendable { case notDetermined, denied, authorized, provisional, ephemeral, unknown }
struct NativeNotificationPermissionSnapshot: Sendable {
    let permission: NativeNotificationPermission
    let alertsEnabled: Bool
}
protocol NativeNotificationSetupCenter {
    func settings(_ completion: @escaping @Sendable (NativeNotificationPermissionSnapshot) -> Void)
    func authorize(_ completion: @escaping @Sendable (Bool, Bool) -> Void)
    func scheduleTest(identifier: String, completion: @escaping @Sendable (Bool) -> Void)
    func pending(_ completion: @escaping @Sendable (Set<String>) -> Void)
    func delivered(_ completion: @escaping @Sendable (Set<String>) -> Void)
}
// The adapter exposes no removal operation. Scheduling a test is never a calendar mutation.
final class NativeSystemNotificationSetupCenter: NativeNotificationSetupCenter {
    private let center: UNUserNotificationCenter
    init(center: UNUserNotificationCenter) { self.center = center }
    func settings(_ completion: @escaping @Sendable (NativeNotificationPermissionSnapshot) -> Void) {
        center.getNotificationSettings { settings in
            let permission: NativeNotificationPermission
            switch settings.authorizationStatus {
            case .notDetermined: permission = .notDetermined
            case .denied: permission = .denied
            case .authorized: permission = .authorized
            case .provisional: permission = .provisional
            case .ephemeral: permission = .ephemeral
            @unknown default: permission = .unknown
            }
            completion(.init(permission: permission, alertsEnabled: settings.alertSetting == .enabled))
        }
    }
    func authorize(_ completion: @escaping @Sendable (Bool, Bool) -> Void) {
        center.requestAuthorization(options: [.alert, .sound]) { allowed, error in completion(allowed, error != nil) }
    }
    static func testRequest(identifier: String) -> UNNotificationRequest {
        let content = UNMutableNotificationContent()
        content.title = "Outlook Lokal · Erinnerungstest"
        content.body = "Dies ist der ausdrücklich angeforderte Test. Es wurde kein Termin verändert."
        content.sound = .default
        return UNNotificationRequest(identifier: identifier, content: content,
            trigger: UNTimeIntervalNotificationTrigger(timeInterval: 5, repeats: false))
    }
    func scheduleTest(identifier: String, completion: @escaping @Sendable (Bool) -> Void) {
        center.add(Self.testRequest(identifier: identifier)) { error in completion(error == nil) }
    }
    func pending(_ completion: @escaping @Sendable (Set<String>) -> Void) {
        center.getPendingNotificationRequests { completion(Set($0.map(\.identifier))) }
    }
    func delivered(_ completion: @escaping @Sendable (Set<String>) -> Void) {
        center.getDeliveredNotifications { completion(Set($0.map { $0.request.identifier })) }
    }
}

@MainActor final class NativeNotificationSetup {
    struct State {
        var message = "macOS-Mitteilungen werden geprüft …"
        var busy = false
        var canRequest = false
        var canTest = false
    }
    private let center: NativeNotificationSetupCenter
    private let changed: @MainActor (State) -> Void
    private let permissionAvailable: @MainActor () -> Void
    private var generation: UInt64 = 0
    private var retired = false
    private(set) var state = State()
    private(set) var testIdentifier: String?
    init(center: NativeNotificationSetupCenter, changed: @escaping @MainActor (State) -> Void,
         permissionAvailable: @escaping @MainActor () -> Void) {
        self.center = center; self.changed = changed; self.permissionAvailable = permissionAvailable
    }
    private func begin() -> UInt64? {
        guard !retired, !state.busy else { return nil }
        generation &+= 1; state.busy = true; changed(state); return generation
    }
    private func current(_ token: UInt64) -> Bool { !retired && generation == token }
    private func finish(_ message: String) { state.message = message; state.busy = false; changed(state) }
    private func apply(_ snapshot: NativeNotificationPermissionSnapshot) -> String {
        state.canRequest = false; state.canTest = false
        switch snapshot.permission {
        case .notDetermined:
            state.canRequest = true
            return "macOS-Mitteilungen: Noch nicht angefragt. Wähle „Mitteilungen erlauben“."
        case .denied:
            return "macOS-Mitteilungen sind gesperrt. Öffne Systemeinstellungen → Mitteilungen → Outlook Lokal, erlaube Mitteilungen und wähle danach „Status prüfen“."
        case .authorized:
            state.canTest = true
            return snapshot.alertsEnabled ? "macOS-Mitteilungen sind erlaubt. Ein Test prüft die Planung; Fokus und macOS können die Anzeige beeinflussen." : "macOS-Mitteilungen sind erlaubt, sichtbare Hinweise aber ausgeschaltet. Prüfe Systemeinstellungen → Mitteilungen → Outlook Lokal."
        case .provisional:
            state.canTest = true
            return "macOS-Mitteilungen sind nur vorläufig und still erlaubt. Ein sichtbarer Hinweis ist damit nicht bestätigt."
        case .ephemeral:
            state.canTest = true
            return "macOS-Mitteilungen sind zeitlich begrenzt erlaubt."
        case .unknown: return "Der macOS-Mitteilungsstatus ist nicht verfügbar. Es wird kein Test geplant."
        }
    }
    func refresh() {
        guard let token = begin() else { return }
        center.settings { [weak self] snapshot in Task { @MainActor in
            guard let self, self.current(token) else { return }
            let message = self.apply(snapshot)
            if self.state.canTest { self.permissionAvailable() }
            guard let identifier = self.testIdentifier else { self.finish(message); return }
            self.center.pending { [weak self] pending in Task { @MainActor in
                guard let self, self.current(token) else { return }
                self.center.delivered { [weak self] delivered in Task { @MainActor in
                    guard let self, self.current(token) else { return }
                    let test: String
                    if delivered.contains(identifier) { test = "Der eigene Test steht laut macOS in der Mitteilungszentrale. Ob du einen Hinweis gesehen hast, ist hier nicht feststellbar." }
                    else if pending.contains(identifier) { test = "Der eigene Test ist laut macOS noch eingeplant; eine Zustellung ist nicht bestätigt." }
                    else { test = "Der eigene Test ist nicht mehr als ausstehend oder in der Mitteilungszentrale erfasst. Die Anzeige ist hier nicht bestätigt." }
                    self.finish(message + "\n" + test)
                }}
            }}
        }}
    }
    func requestPermission() {
        guard state.canRequest, let token = begin() else { return }
        center.authorize { [weak self] _, failed in Task { @MainActor in
            guard let self, self.current(token) else { return }
            if failed { self.finish("Die macOS-Freigabe konnte nicht geprüft werden. Wähle „Status prüfen“."); return }
            self.state.busy = false; self.refresh()
        }}
    }
    func test() {
        guard state.canTest, let token = begin() else { return }
        // Re-read permission for every deliberate test; previous state is not authorization.
        center.settings { [weak self] snapshot in Task { @MainActor in
            guard let self, self.current(token) else { return }
            let message = self.apply(snapshot)
            guard self.state.canTest else { self.finish(message); return }
            let identifier = "outlook-permission-test-" + UUID().uuidString.lowercased()
            self.center.scheduleTest(identifier: identifier) { [weak self] accepted in Task { @MainActor in
                guard let self, self.current(token) else { return }
                if accepted {
                    self.testIdentifier = identifier
                    self.permissionAvailable()
                    self.finish("Test von macOS angenommen: in etwa 5 Sekunden vorgesehen. Das bestätigt noch keine Anzeige. Wähle danach „Status prüfen“ und kontrolliere selbst die Mitteilungszentrale.")
                } else { self.finish("macOS hat den Test nicht angenommen. Eine Zustellung ist nicht bestätigt. Wähle „Status prüfen“.") }
            }}
        }}
    }
    func retire() { retired = true; generation &+= 1 }
}
