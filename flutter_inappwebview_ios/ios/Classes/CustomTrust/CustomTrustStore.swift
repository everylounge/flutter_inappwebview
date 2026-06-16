import Foundation
import Security

/// Holds extra root certificates, provided by the consumer app via its iOS
/// bundle, used for union TLS trust in `InAppWebView`. When empty,
/// `isConfigured` is `false` and the fork keeps its original behavior.
final class CustomTrustStore {
    static let shared = CustomTrustStore()
    private init() {}

    private let lock = NSLock()
    private var anchors: [SecCertificate] = []

    private static let supportedExtensions = ["cer", "der", "crt", "pem"]

    /// Optional bundle subdirectory; when present, only it is scanned.
    private static let subdirectory = "custom_trust"

    var isConfigured: Bool {
        lock.lock(); defer { lock.unlock() }
        return !anchors.isEmpty
    }

    /// Loads anchors from the app bundle: the `custom_trust` folder if it
    /// exists, otherwise the whole bundle.
    func loadFromMainBundle(bundle: Bundle = .main) {
        var urls: [URL] = []

        for ext in Self.supportedExtensions {
            if let inSubdir = bundle.urls(forResourcesWithExtension: ext, subdirectory: Self.subdirectory) {
                urls.append(contentsOf: inSubdir)
            }
        }

        if urls.isEmpty {
            for ext in Self.supportedExtensions {
                if let inBundle = bundle.urls(forResourcesWithExtension: ext, subdirectory: nil) {
                    urls.append(contentsOf: inBundle)
                }
            }
        }

        let dataList = urls.compactMap { try? Data(contentsOf: $0) }
        configure(certDataList: dataList)
    }

    /// Parses certificate bytes (DER or PEM) into anchors.
    func configure(certDataList: [Data]) {
        let parsed = certDataList.compactMap { Self.makeCertificate(from: $0) }
        lock.lock(); anchors = parsed; lock.unlock()
    }

    /// Union evaluation: system trust OR the extra roots.
    func evaluate(serverTrust: SecTrust, host: String) -> Bool {
        SecTrustSetPolicies(serverTrust, SecPolicyCreateSSL(true, host as CFString))

        var err: CFError?
        if SecTrustEvaluateWithError(serverTrust, &err) { return true }

        lock.lock(); let anchors = self.anchors; lock.unlock()
        guard !anchors.isEmpty else { return false }
        SecTrustSetAnchorCertificates(serverTrust, anchors as CFArray)
        SecTrustSetAnchorCertificatesOnly(serverTrust, true)
        err = nil
        return SecTrustEvaluateWithError(serverTrust, &err)
    }

    private static func makeCertificate(from data: Data) -> SecCertificate? {
        if let cert = SecCertificateCreateWithData(nil, data as CFData) { return cert } // DER
        guard let text = String(data: data, encoding: .utf8),
              let der = pemToDer(text) else { return nil }
        return SecCertificateCreateWithData(nil, der as CFData) // PEM
    }

    private static func pemToDer(_ pem: String) -> Data? {
        let body = pem.split(separator: "\n").filter {
            !$0.contains("BEGIN CERTIFICATE") && !$0.contains("END CERTIFICATE")
        }.joined()
        return Data(base64Encoded: body)
    }
}
