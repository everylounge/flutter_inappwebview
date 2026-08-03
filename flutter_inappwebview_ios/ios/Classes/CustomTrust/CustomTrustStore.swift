import Foundation
import Security
import WebKit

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

    private static let dartBlockersIdentifier = "ContentBlockingRules"
    private static let cleartextBlockIdentifier = "CustomTrustCleartextBlock"
    private static let cleartextBlockRules =
        #"[{"trigger":{"url-filter":"^http://"},"action":{"type":"block"}}]"#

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
        NSLog(
            "[CustomTrust] loadFromMainBundle: found \(urls.count) file(s), read \(dataList.count) data blob(s)"
        )
        for u in urls { NSLog("[CustomTrust]   file: \(u.lastPathComponent)") }
        configure(certDataList: dataList)
    }

    /// Parses certificate bytes (DER or PEM) into anchors.
    func configure(certDataList: [Data]) {
        let parsed = certDataList.compactMap { Self.makeCertificate(from: $0) }
        lock.lock(); anchors = parsed; lock.unlock()
        NSLog(
            "[CustomTrust] configure: parsed \(parsed.count)/\(certDataList.count) certificate(s) into anchors")
    }

    /// Union evaluation: system trust OR the extra roots.
    ///
    /// The verdict is computed on a SEPARATE SecTrust built from the same
    /// certificate chain, so `serverTrust` stays pristine. On success the
    /// system-store failure is waived on the ORIGINAL `serverTrust` via trust
    /// exceptions — the exact same recipe as the plugin's PROCEED path
    /// (workaround for issue #1924), which is known to survive the trip to
    /// WebKit's networking process.
    func evaluate(serverTrust: SecTrust, host: String) -> Bool {
        lock.lock(); let anchors = self.anchors; lock.unlock()
        NSLog("[CustomTrust] evaluate: host=\(host), anchors=\(anchors.count)")

        // 1) Plain system evaluation on the untouched server trust.
        var err: CFError?
        if SecTrustEvaluateWithError(serverTrust, &err) {
            NSLog("[CustomTrust] evaluate: system trust PASSED")
            return true
        }
        NSLog("[CustomTrust] evaluate: system trust failed: \(String(describing: err))")

        guard !anchors.isEmpty else {
            NSLog("[CustomTrust] evaluate: no anchors configured -> false")
            return false
        }

        // 2) Decide legitimacy on a separate trust: same chain, SSL policy for
        //    this host, our bundled anchors only.
        var chain: [SecCertificate] = []
        if #available(iOS 15.0, *) {
            chain = (SecTrustCopyCertificateChain(serverTrust) as? [SecCertificate]) ?? []
        } else {
            for i in 0..<SecTrustGetCertificateCount(serverTrust) {
                if let cert = SecTrustGetCertificateAtIndex(serverTrust, i) {
                    chain.append(cert)
                }
            }
        }
        guard !chain.isEmpty else {
            NSLog("[CustomTrust] evaluate: empty certificate chain -> false")
            return false
        }

        var verifyTrust: SecTrust?
        let policy = SecPolicyCreateSSL(true, host as CFString)
        guard
            SecTrustCreateWithCertificates(chain as CFArray, policy, &verifyTrust) == errSecSuccess,
            let vTrust = verifyTrust
        else {
            NSLog("[CustomTrust] evaluate: failed to create verification trust -> false")
            return false
        }
        SecTrustSetAnchorCertificates(vTrust, anchors as CFArray)
        SecTrustSetAnchorCertificatesOnly(vTrust, true)
        err = nil
        let trustedByAnchors = SecTrustEvaluateWithError(vTrust, &err)
        NSLog(
            "[CustomTrust] evaluate: trustedByAnchors=\(trustedByAnchors), err=\(String(describing: err))"
        )

        guard trustedByAnchors else {
            if let props = SecTrustCopyProperties(vTrust) as? [[String: Any]] {
                NSLog("[CustomTrust] evaluate: trust properties=\(props)")
            }
            return false
        }

        // 3) Waive the system-store failure on the pristine original trust,
        //    exactly like the PROCEED path does.
        let exceptions = SecTrustCopyExceptions(serverTrust)
        SecTrustSetExceptions(serverTrust, exceptions)

        // Sanity check: the exception must flip the evaluation to true. If it
        // doesn't, the failure is not exceptable and this log is the answer.
        err = nil
        let excepted = SecTrustEvaluateWithError(serverTrust, &err)
        NSLog(
            "[CustomTrust] evaluate: post-exception evaluation=\(excepted), err=\(String(describing: err))"
        )
        return excepted
    }

    @available(iOS 11.0, *)
    func installContentRules(
        on userContentController: WKUserContentController,
        dartBlockers: [[String: [String: Any]]],
        completion: @escaping () -> Void
    ) {
        let group = DispatchGroup()
        var dartList: WKContentRuleList?
        var cleartextList: WKContentRuleList?

        if !dartBlockers.isEmpty {
            group.enter()
            do {
                let jsonData = try JSONSerialization.data(withJSONObject: dartBlockers, options: [])
                let blockRules = String(data: jsonData, encoding: .utf8)
                WKContentRuleListStore.default().compileContentRuleList(
                    forIdentifier: Self.dartBlockersIdentifier,
                    encodedContentRuleList: blockRules
                ) { list, error in
                    if let error = error {
                        print(error.localizedDescription)
                    }
                    dartList = list
                    group.leave()
                }
            } catch {
                print(error.localizedDescription)
                group.leave()
            }
        }

        if isConfigured {
            group.enter()
            WKContentRuleListStore.default().compileContentRuleList(
                forIdentifier: Self.cleartextBlockIdentifier,
                encodedContentRuleList: Self.cleartextBlockRules
            ) { list, error in
                if let error = error {
                    NSLog(
                        "[CustomTrust] cleartext content rule compile error: \(error.localizedDescription)"
                    )
                }
                cleartextList = list
                group.leave()
            }
        }

        group.notify(queue: .main) {
            if let dartList = dartList {
                userContentController.add(dartList)
            }
            if let cleartextList = cleartextList {
                userContentController.add(cleartextList)
                NSLog("[CustomTrust] installed cleartext HTTP content rule")
            }
            completion()
        }
    }

    private static func der(of cert: SecCertificate) -> Data {
        SecCertificateCopyData(cert) as Data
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
