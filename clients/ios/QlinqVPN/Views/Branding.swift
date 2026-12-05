import SwiftUI

struct BrandHeader: View {
    @Environment(\.colorScheme) private var colorScheme
    let profileCount: Int

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Image(colorScheme == .dark ? "UrsoidLogoDark" : "UrsoidLogoLight")
                .resizable()
                .scaledToFit()
                .frame(width: 184)
                .accessibilityLabel("URSOID")
            Text("qlinq-vpn")
                .font(.title2.bold())
            Text("QUIC · Multipath · FEC · \(profileCount) profile\(profileCount == 1 ? "" : "s")")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct BrandBadge: View {
    let size: CGFloat

    var body: some View {
        Image("UrsoidBadge")
            .resizable()
            .scaledToFit()
            .frame(width: size, height: size)
            .accessibilityLabel("URSOID")
    }
}
