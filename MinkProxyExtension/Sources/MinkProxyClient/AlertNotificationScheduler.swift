import Foundation
#if canImport(UserNotifications)
    import UserNotifications
#endif

/// Abstraction for presenting local OS quota/expiry/security notifications.
public protocol AlertNotificationPresenter: Sendable {
    func present(alert: ClientAlertDTO) async throws
}

#if canImport(UserNotifications)
    /// Production `UNUserNotificationCenter` presenter for iOS/macOS local notifications.
    public struct UserNotificationsAlertPresenter: AlertNotificationPresenter {
        public init() {}

        public func present(alert: ClientAlertDTO) async throws {
            let center = UNUserNotificationCenter.current()
            let content = UNMutableNotificationContent()
            content.title = alert.title
            content.body = alert.body
            content.sound = alert.severity == "critical" ? .defaultCritical : .default
            content.userInfo = [
                "alertId": alert.id,
                "alertKind": alert.alertKind,
                "thresholdKey": alert.thresholdKey,
            ]
            let request = UNNotificationRequest(
                identifier: "minkproxy.alert.\(alert.id)",
                content: content,
                trigger: nil
            )
            try await center.add(request)
        }
    }
#endif

/// Deduplicates incoming `pendingAlerts` from `/profile` or `/heartbeat` and dispatches each alert once.
public actor AlertNotificationCoordinator {
    private let presenter: any AlertNotificationPresenter
    private var deliveredAlertIDs = Set<String>()

    public init(presenter: any AlertNotificationPresenter) {
        self.presenter = presenter
    }

    /// Presents any unseen alerts and returns the IDs newly presented in this batch.
    @discardableResult
    public func deliverNewAlerts(_ alerts: [ClientAlertDTO]) async -> [String] {
        var newlyDelivered: [String] = []
        for alert in alerts {
            guard !deliveredAlertIDs.contains(alert.id) else { continue }
            do {
                try await presenter.present(alert: alert)
                deliveredAlertIDs.insert(alert.id)
                newlyDelivered.append(alert.id)
            } catch {
                continue
            }
        }
        return newlyDelivered
    }

    public func resetDeliveredHistory() {
        deliveredAlertIDs.removeAll()
    }
}
