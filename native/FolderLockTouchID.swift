// Folder Lock Touch ID helper for macOS.
//
// The plugin compiles this file on the user's Mac only when they turn on "Touch ID on this Mac",
// and deletes the program when they turn it off. It never sees or stores the vault key.
//
// It holds one P-256 key inside the Mac's Secure Enclave, created with a rule that the key can only be
// used after a fingerprint check (biometryCurrentSet: adding or removing a fingerprint retires it).
// The plugin wraps the vault key with a secret that only this Secure Enclave key can recompute
// (ECDH with a public key the plugin keeps), so the vault key only comes back after Touch ID.
//
// Commands (JSON is printed to stdout; input JSON is read from stdin):
//   version                       -> {"ok":true,"version":1}
//   available                     -> {"ok":true,"biometrics":bool,"secureEnclave":bool}
//   create                        -> {"ok":true,"handle":b64,"publicKey":b64}
//   derive  {"handle","peer","reason"}  -> {"ok":true,"secret":b64}    (asks for Touch ID)
// Errors: {"ok":false,"code":"...","error":"..."} with exit code 1.

import CryptoKit
import Foundation
import LocalAuthentication
import Security

func reply(_ obj: [String: Any]) -> Never {
    let data = (try? JSONSerialization.data(withJSONObject: obj)) ?? Data("{\"ok\":false}".utf8)
    FileHandle.standardOutput.write(data)
    exit((obj["ok"] as? Bool) == true ? 0 : 1)
}

func fail(_ code: String, _ message: String) -> Never {
    reply(["ok": false, "code": code, "error": message])
}

func readInput() -> [String: Any] {
    let data = FileHandle.standardInput.readDataToEndOfFile()
    guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
        fail("bad-input", "Expected JSON on standard input.")
    }
    return obj
}

func base64Field(_ obj: [String: Any], _ name: String) -> Data {
    guard let s = obj[name] as? String, let d = Data(base64Encoded: s) else {
        fail("bad-input", "Missing or invalid field: \(name)")
    }
    return d
}

func authenticate(_ context: LAContext, reason: String) {
    let done = DispatchSemaphore(value: 0)
    var failure: Error?
    context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { ok, error in
        if !ok { failure = error ?? NSError(domain: "FolderLock", code: -1) }
        done.signal()
    }
    done.wait()
    if let error = failure {
        if let la = error as? LAError {
            switch la.code {
            case .userCancel, .appCancel, .systemCancel, .userFallback:
                fail("cancelled", "Touch ID was cancelled.")
            case .biometryLockout:
                fail("lockout", "Touch ID is locked after too many tries. Unlock your Mac with its password, then try again.")
            case .biometryNotEnrolled, .biometryNotAvailable:
                fail("unavailable", "Touch ID isn't set up on this Mac.")
            default:
                break
            }
        }
        fail("auth-failed", "Touch ID didn't recognize the fingerprint.")
    }
}

let args = CommandLine.arguments
guard args.count >= 2 else { fail("usage", "Usage: version | available | create | derive") }

switch args[1] {
case "version":
    reply(["ok": true, "version": 1])

case "available":
    var error: NSError?
    let biometrics = LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
    reply(["ok": true, "biometrics": biometrics, "secureEnclave": SecureEnclave.isAvailable])

case "create":
    guard SecureEnclave.isAvailable else { fail("no-secure-enclave", "This Mac has no Secure Enclave.") }
    var cfError: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet], &cfError
    ) else {
        fail("create-failed", "Couldn't set up the Touch ID rule: \(String(describing: cfError?.takeRetainedValue()))")
    }
    do {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
        reply([
            "ok": true,
            "handle": key.dataRepresentation.base64EncodedString(),
            "publicKey": key.publicKey.x963Representation.base64EncodedString(),
        ])
    } catch {
        fail("create-failed", "Couldn't create the Secure Enclave key: \(error)")
    }

case "derive":
    let input = readInput()
    let handle = base64Field(input, "handle")
    let peer = base64Field(input, "peer")
    let reason = (input["reason"] as? String) ?? "unlock your private folders"
    let context = LAContext()
    context.touchIDAuthenticationAllowableReuseDuration = 0
    authenticate(context, reason: reason)
    let key: SecureEnclave.P256.KeyAgreement.PrivateKey
    do {
        key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: handle, authenticationContext: context)
    } catch {
        fail("key-invalid", "The Touch ID key on this Mac is no longer valid (fingerprints may have changed). Turn Touch ID off and on again.")
    }
    do {
        let peerKey = try P256.KeyAgreement.PublicKey(x963Representation: peer)
        let shared = try key.sharedSecretFromKeyAgreement(with: peerKey)
        let bytes = shared.withUnsafeBytes { Data($0) }
        reply(["ok": true, "secret": bytes.base64EncodedString()])
    } catch {
        fail("key-invalid", "The Touch ID key on this Mac couldn't be used: \(error). Turn Touch ID off and on again.")
    }

default:
    fail("usage", "Unknown command: \(args[1])")
}
