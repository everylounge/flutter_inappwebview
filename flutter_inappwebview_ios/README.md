# flutter\_inappwebview\_ios

The Apple iOS WKWebView implementation of [`flutter_inappwebview`](https://pub.dev/packages/flutter_inappwebview).

## Usage

This package is [endorsed](https://flutter.dev/docs/development/packages-and-plugins/developing-packages#endorsed-federated-plugin),
which means you can simply use `flutter_inappwebview`
normally. This package will be automatically included in your app when you do,
so you do not need to add it to your `pubspec.yaml`.

However, if you `import` this package to use any of its APIs directly, you
should add it to your `pubspec.yaml` as usual.

## Custom trust anchors (fork addition, iOS only)

Lets `InAppWebView` trust extra root certificates that the consumer app ships in
its iOS bundle. Mode is **union**: a connection is accepted if the server
certificate is valid against the system trust store **OR** the extra roots.
Hostname and expiration are always enforced (`SecPolicyCreateSSL(true, host)`).
This is not certificate pinning.

### How to add certificates

1. In Xcode, add the root certificate files to the **Runner** target (they must
   appear under *Build Phases -> Copy Bundle Resources*).
2. Supported extensions: `.cer`, `.der`, `.crt`, `.pem` (DER or PEM).
3. Optionally put them in a folder named `custom_trust`. If present, only that
   folder is loaded; otherwise the whole bundle is scanned by extension.

Certificates are loaded automatically at plugin startup; no Dart/app code is
needed.

### Behavior

- No certificates in the bundle => unchanged upstream behavior (system CAs only).
- System trust is checked first; extra roots are tried only if it rejects the chain.
- A credential is returned only after a successful `SecTrustEvaluateWithError`.