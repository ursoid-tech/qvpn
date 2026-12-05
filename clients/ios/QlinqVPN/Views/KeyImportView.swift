import Security
import SwiftUI
import UniformTypeIdentifiers

struct KeyImportView: View {
    @Environment(\.dismiss) private var dismiss
    @Binding var stagedKey: [UInt8]?

    @State private var keyInput = ""
    @State private var showingFilePicker = false
    @State private var errorMessage: String?
    @State private var fingerprint: String?

    var body: some View {
        NavigationStack {
            Form {
                Section(header: Text("Generate new key"), footer: Text("Copy the base64 output to your qlinq-vpn server.")) {
                    Button {
                        generateRandomKey()
                    } label: {
                        Label("Generate 32-Byte Key", systemImage: "wand.and.stars")
                    }
                }

                Section(header: Text("Import from file"), footer: Text("Select a 32-byte binary or base64 key file.")) {
                    Button {
                        showingFilePicker = true
                    } label: {
                        Label("Choose File", systemImage: "doc")
                    }
                }

                Section(header: Text("Paste key"), footer: Text("Base64 (44 chars) or hex (64 chars).")) {
                    TextField("Key", text: $keyInput, axis: .vertical)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .lineLimit(2 ... 5)
                    Button("Import Text") {
                        importKeyText(keyInput)
                    }
                    .disabled(keyInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }

                if let fingerprint {
                    Section("Key fingerprint") {
                        HStack {
                            Text(fingerprint)
                                .font(.system(.body, design: .monospaced))
                            Spacer()
                            Button {
                                UIPasteboard.general.string = fingerprint
                            } label: {
                                Image(systemName: "doc.on.doc")
                            }
                        }
                    }
                }

                if let errorMessage {
                    Section {
                        Label(errorMessage, systemImage: "xmark.circle.fill")
                            .foregroundStyle(.red)
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .background(Color("Surface"))
            .toolbarBackground(Color("Surface"), for: .navigationBar)
            .toolbarBackground(.visible, for: .navigationBar)
            .navigationTitle("VPN Key")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
            .fileImporter(
                isPresented: $showingFilePicker,
                allowedContentTypes: [.data, .plainText],
                allowsMultipleSelection: false
            ) { result in
                importFile(result)
            }
        }
    }

    private func generateRandomKey() {
        var bytes = [UInt8](repeating: 0, count: 32)
        if SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess {
            keyInput = Data(bytes).base64EncodedString()
            commitKey(bytes)
        }
    }

    private func importKeyText(_ raw: String) {
        let cleaned = String(raw.unicodeScalars.filter { !CharacterSet.whitespacesAndNewlines.contains($0) })
        if cleaned.count == 64, cleaned.allSatisfy(\.isHexDigit) {
            var bytes = [UInt8]()
            bytes.reserveCapacity(32)
            var idx = cleaned.startIndex
            for _ in 0 ..< 32 {
                let next = cleaned.index(idx, offsetBy: 2)
                guard let b = UInt8(cleaned[idx ..< next], radix: 16) else {
                    errorMessage = "Invalid hex key"
                    return
                }
                bytes.append(b)
                idx = next
            }
            commitKey(bytes)
            return
        }
        guard let data = Data(base64Encoded: cleaned), data.count == 32 else {
            errorMessage = "Expected 32-byte base64 or 64-char hex key"
            return
        }
        commitKey(Array(data))
    }

    private func importFile(_ result: Result<[URL], Error>) {
        switch result {
        case let .success(urls):
            guard let url = urls.first else { return }
            guard url.startAccessingSecurityScopedResource() else {
                errorMessage = "Cannot access selected file"
                return
            }
            defer { url.stopAccessingSecurityScopedResource() }
            do {
                let file = try FileHandle(forReadingFrom: url)
                defer { try? file.close() }
                let data = try file.read(upToCount: 4097) ?? Data()
                guard data.count <= 4096 else {
                    errorMessage = "Key file exceeds 4096 bytes"
                    return
                }
                if data.count == 32 {
                    commitKey(Array(data))
                } else if let str = String(data: data, encoding: .utf8) {
                    importKeyText(str)
                } else {
                    errorMessage = "File is not a valid 32-byte key"
                }
            } catch {
                errorMessage = error.localizedDescription
            }
        case let .failure(err):
            errorMessage = err.localizedDescription
        }
    }

    private func commitKey(_ key: [UInt8]) {
        guard key.contains(where: { $0 != 0 }) else {
            errorMessage = "VPN key must not be all zeros"
            return
        }
        stagedKey = key
        fingerprint = KeyStorage.fingerprint(of: key)
        errorMessage = nil
    }
}
