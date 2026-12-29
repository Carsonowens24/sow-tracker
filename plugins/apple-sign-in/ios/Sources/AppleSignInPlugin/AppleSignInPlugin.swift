import AuthenticationServices
import Capacitor
import Foundation
import UIKit

// Shows Apple's own sign-in sheet and hands its signed answer to the app. The online service checks it.
// AppleSignIn.signIn({ nonce }) -> { idToken, code, name }. Closing the sheet fails with the code CANCELED.
@objc(AppleSignInPlugin)
public class AppleSignInPlugin: CAPPlugin, CAPBridgedPlugin {
    public let identifier = "AppleSignInPlugin"
    public let jsName = "AppleSignIn"
    public let pluginMethods: [CAPPluginMethod] = [
        CAPPluginMethod(name: "signIn", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "buzz", returnType: CAPPluginReturnPromise)
    ]
    private var waiting: CAPPluginCall?
    private var controller: ASAuthorizationController?

    // A small buzz under the finger: "tap" for buttons, "ok" when something saved, "bad" when it did not
    @objc func buzz(_ call: CAPPluginCall) {
        let kind = call.getString("kind") ?? "tap"
        DispatchQueue.main.async {
            switch kind {
            case "ok": UINotificationFeedbackGenerator().notificationOccurred(.success)
            case "bad": UINotificationFeedbackGenerator().notificationOccurred(.warning)
            default: UIImpactFeedbackGenerator(style: .light).impactOccurred()
            }
            call.resolve()
        }
    }

    @objc func signIn(_ call: CAPPluginCall) {
        guard let nonce = call.getString("nonce"), !nonce.isEmpty else {
            call.reject("A nonce is needed")
            return
        }
        DispatchQueue.main.async {
            if self.waiting != nil {
                call.reject("Sign-in is already open", "BUSY")
                return
            }
            let request = ASAuthorizationAppleIDProvider().createRequest()
            request.requestedScopes = [.fullName]
            request.nonce = nonce
            let sheet = ASAuthorizationController(authorizationRequests: [request])
            sheet.delegate = self
            sheet.presentationContextProvider = self
            self.waiting = call
            self.controller = sheet
            sheet.performRequests()
        }
    }

    private func finish() -> CAPPluginCall? {
        let call = waiting
        waiting = nil
        controller = nil
        return call
    }
}

extension AppleSignInPlugin: ASAuthorizationControllerDelegate, ASAuthorizationControllerPresentationContextProviding {
    public func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        return bridge?.webView?.window ?? ASPresentationAnchor()
    }

    public func authorizationController(controller: ASAuthorizationController, didCompleteWithAuthorization authorization: ASAuthorization) {
        let call = finish()
        guard let person = authorization.credential as? ASAuthorizationAppleIDCredential,
              let tokenData = person.identityToken, let token = String(data: tokenData, encoding: .utf8) else {
            call?.reject("Apple sent no sign-in")
            return
        }
        let code = person.authorizationCode.flatMap { String(data: $0, encoding: .utf8) } ?? ""
        // Apple gives the name only the first time someone signs in to the app
        let name = [person.fullName?.givenName, person.fullName?.familyName].compactMap { $0 }.joined(separator: " ")
        call?.resolve(["idToken": token, "code": code, "name": name])
    }

    public func authorizationController(controller: ASAuthorizationController, didCompleteWithError error: Error) {
        let canceled = (error as? ASAuthorizationError)?.code == .canceled
        finish()?.reject(canceled ? "Sign-in was canceled" : error.localizedDescription, canceled ? "CANCELED" : "FAILED")
    }
}
