import Foundation
import os.log

private let logger = Logger(subsystem: "io.sleepybishop.ios.qlinqvpn", category: "tunnel")

func qlog(_ message: String) {
    logger.info("\(message, privacy: .public)")
}
