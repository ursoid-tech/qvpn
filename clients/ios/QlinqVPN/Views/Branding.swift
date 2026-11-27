import SwiftUI

struct BrandHeader: View {
    let profileCount: Int

    var body: some View {
        HStack(spacing: 12) {
            BrandBadge(size: 40)
            VStack(alignment: .leading, spacing: 2) {
                Text("qlinq-vpn")
                    .font(.system(size: 20, weight: .bold, design: .rounded))
                Text("qlinq QUIC · Multipath + FEC (\(profileCount) profile\(profileCount == 1 ? "" : "s"))")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
        }
    }
}

struct BrandBadge: View {
    let size: CGFloat

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: size * 0.28, style: .continuous)
                .fill(Color("AccentColor").opacity(0.15))
                .frame(width: size, height: size)
            Image(systemName: "network.badge.shield.half.filled")
                .font(.system(size: size * 0.48, weight: .semibold))
                .foregroundStyle(Color("AccentColor"))
        }
    }
}
