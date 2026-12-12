import EpidermisWalletUI
import SwiftUI
import UniformTypeIdentifiers

@main struct ZoomPilotApp: App {
  @StateObject private var model = PilotWallet()
  @State private var importing = false
  @State private var importingFile = false
  @State private var fileError = ""

  var body: some Scene {
    WindowGroup {
      NavigationStack {
        Form {
          if let party = model.party {
            Section("Service") {
              Text(party.origin.absoluteString)
            }
            enrollment
          } else {
            Button("Import pairing file") { importing = true }
          }
          if !model.message.isEmpty { Text(model.message) }
          if !fileError.isEmpty { Text(fileError) }
          if model.sending { ProgressView("Sending approval…") }
          if model.canRetry {
            Button("Retry delivery") { Task { await model.sendPendingApproval() } }
            Button("Discard approval", role: .destructive) { model.discardPendingApproval() }
          }
        }
        .navigationTitle("Epidermis Pilot")
      }
      .task { await model.restorePairing() }
      .onOpenURL(perform: model.openInvitation)
      .fileImporter(isPresented: $importing, allowedContentTypes: [.json]) { result in
        switch result {
        case .success(let url):
          importingFile = true
          Task {
            await model.importFile(url)
            importingFile = false
          }
        case .failure(let error): fileError = error.localizedDescription
        }
      }
      .sheet(item: $model.review) { review in
        ApprovalScreen(
          wallet: model.wallet, party: review.party, credentialID: review.credentialID,
          requestID: review.invitation.requestID
        ) { decision in
          switch decision {
          case .approved(let approval):
            model.deliver(approval, for: review)
          case .rejected: break
          }
          model.review = nil
        }
      }
    }
  }

  private var enrollment: some View {
    Section("Enrollment") {
      if let key = model.publicKey {
        ShareLink(item: key) { Text("Share public key") }
        Button("Import enrollment credential") { importing = true }
        if !model.credentials.isEmpty {
          Picker("Credential", selection: $model.selectedCredential) {
            ForEach(model.credentials, id: \.id) { credential in
              Text(credential.issuer + " · " + credential.id.prefix(8)).tag(credential.id)
            }
          }
          Text("Open the invitation in Safari to review the request.")
        }
      } else {
        Button("Create enrollment key") { Task { await model.provisionKey(recover: false) } }
        Button("Recover existing key") { Task { await model.provisionKey(recover: true) } }
      }
    }
    .disabled(importingFile)
  }
}
