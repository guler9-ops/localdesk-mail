import Foundation
import Security
import Darwin

// BEGIN VAULT CAS CORE
enum VaultAtomicError: Error { case unavailable, conflict, invalid }
func withVaultLock<T>(_ scope: String, root suppliedRoot: URL? = nil, action: () throws -> T) throws -> T {
    let root = suppliedRoot ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        .appendingPathComponent("Outlook Lokal/Keychain Locks", isDirectory: true)
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700])
    let descriptor = open(root.appendingPathComponent(scope + ".lock").path, O_CREAT | O_RDWR | O_NOFOLLOW, 0o600)
    guard descriptor >= 0 else { throw VaultAtomicError.unavailable }
    defer { close(descriptor) }
    var info = stat()
    guard fstat(descriptor, &info) == 0, info.st_uid == getuid(),
        (info.st_mode & S_IFMT) == S_IFREG else { throw VaultAtomicError.unavailable }
    guard flock(descriptor, LOCK_EX) == 0 else { throw VaultAtomicError.unavailable }
    defer { flock(descriptor, LOCK_UN) }
    return try action()
}
func compareVaultRows(_ request: Data, maximumRows: Int = 20, read: () throws -> Data, write: (Data) throws -> Void) throws {
    guard let payload = try JSONSerialization.jsonObject(with: request) as? [String: Any],
        let expected = payload["expected"] as? [Any], let replacement = payload["replacement"] as? [Any],
        maximumRows >= 1, maximumRows <= 21, expected.count <= maximumRows, replacement.count <= maximumRows else { throw VaultAtomicError.invalid }
    let current = try JSONSerialization.jsonObject(with: read())
    guard current is [Any] else { throw VaultAtomicError.conflict }
    let canonical = try JSONSerialization.data(withJSONObject: current, options: [.sortedKeys])
    guard canonical == (try JSONSerialization.data(withJSONObject: expected, options: [.sortedKeys])) else {
        throw VaultAtomicError.conflict
    }
    let result = try JSONSerialization.data(withJSONObject: replacement, options: [.sortedKeys])
    guard result.count <= 250_000 else { throw VaultAtomicError.invalid }
    try write(result)
}
// END VAULT CAS CORE

let arguments = CommandLine.arguments
let services = ["channels": "Outlook Local Social Channels", "webhooks": "Outlook Local Webhooks",
                "webhooks-in": "Outlook Local Incoming Webhooks", "api-clients": "Outlook Local API Clients",
                "cloud-connector": "Outlook Local Cloud Connector",
                "google-oauth-client": "Outlook Local Google OAuth Client",
                
                "google-calendars": "Outlook Local Google Calendars",
                "yahoo-oauth": "Outlook Local Yahoo OAuth",
                "fastmail-oauth": "Outlook Local Fastmail OAuth",
                "google-vacation": "Outlook Local Gmail Vacation",
                "google-freebusy": "Outlook Local Google Availability",
                "dav-accounts": "Outlook Local DAV Accounts",
                "mail-translation": "Outlook Local Mail Translation",
                "google-contact-photos": "Outlook Local Google Contact Photos",
                "google-contact-import": "Outlook Local Google Contact Import"]
guard (arguments.count == 3 || (arguments.count == 4 && services[arguments[3]] != nil)),
      let port = Int(arguments[2]), (1024...65535).contains(port),
      ["read", "write", "clear", "compare-and-swap"].contains(arguments[1]) else { exit(2) }

let service = arguments.count == 4 ? services[arguments[3]]! : "Outlook Local Mail Accounts"
let account = arguments.count == 4 && arguments[3] == "google-oauth-client" ? "desktop-client" : "loopback-" + String(port)
let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrService as String: service,
    kSecAttrAccount as String: account,
    kSecAttrSynchronizable as String: false
]
let action = arguments[1]
func readVault() throws -> Data {
    var search = query
    search[kSecReturnData as String] = true
    search[kSecMatchLimit as String] = kSecMatchLimitOne
    var result: CFTypeRef?
    let status = SecItemCopyMatching(search as CFDictionary, &result)
    if status == errSecSuccess, let data = result as? Data {
        return data
    } else if status == errSecItemNotFound {
        return Data("[]".utf8)
    }
    throw VaultAtomicError.unavailable
}
func writeVault(_ data: Data) throws {
    let update = [kSecValueData as String: data]
    var status = SecItemUpdate(query as CFDictionary, update as CFDictionary)
    if status == errSecItemNotFound {
        var add = query
        add[kSecValueData as String] = data
        status = SecItemAdd(add as CFDictionary, nil)
    }
    guard status == errSecSuccess else { throw VaultAtomicError.unavailable }
}
do {
    let payload = action == "write" || action == "compare-and-swap"
        ? FileHandle.standardInput.readDataToEndOfFile() : Data()
    if action == "write" || action == "compare-and-swap" {
        guard !payload.isEmpty, payload.count <= (action == "compare-and-swap" ? 510_000 : 250_000) else { exit(3) }
    }
    try withVaultLock((arguments.count == 4 ? arguments[3] : "mail") + "-" + account) {
        if action == "read" {
            FileHandle.standardOutput.write(try readVault())
        } else if action == "clear" {
            let status = SecItemDelete(query as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else { throw VaultAtomicError.unavailable }
        } else if action == "compare-and-swap" {
            try compareVaultRows(payload, maximumRows: arguments.count == 4 && arguments[3] == "fastmail-oauth" ? 21 : 20, read: readVault, write: writeVault)
        } else {
            try writeVault(payload)
        }
    }
} catch VaultAtomicError.conflict { exit(4)
} catch { exit(1)
}
