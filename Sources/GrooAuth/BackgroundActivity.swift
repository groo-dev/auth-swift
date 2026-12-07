import Foundation

/// Keeps the process running while it holds the cross-process refresh lock.
///
/// iOS: `ProcessInfo.performExpiringActivity`, which app extensions may call
/// (`UIApplication.beginBackgroundTask` is unavailable to them). Its block holds
/// a background assertion for as long as it does not return, so it waits until
/// `end()`. When the system is about to suspend the process anyway it calls the
/// block again with `expired == true` — and if no assertion could be taken at
/// all, calls it ONLY that way — and `onExpire` runs so the caller can cancel
/// and give the lock up rather than be suspended holding it (0xdead10cc).
///
/// macOS: a `ProcessInfo` activity, which keeps App Nap off it. macOS does not
/// suspend processes for holding a lock, so `onExpire` never runs there.
final class BackgroundActivity: @unchecked Sendable {
    #if os(macOS)
    private let token: NSObjectProtocol

    private init(token: NSObjectProtocol) { self.token = token }

    static func begin(reason: String, onExpire: @escaping @Sendable () -> Void) -> BackgroundActivity {
        BackgroundActivity(token: ProcessInfo.processInfo.beginActivity(
            options: .userInitiatedAllowingIdleSystemSleep, reason: reason))
    }

    func end() { ProcessInfo.processInfo.endActivity(token) }
    #else
    private let finished = DispatchSemaphore(value: 0)

    static func begin(reason: String, onExpire: @escaping @Sendable () -> Void) -> BackgroundActivity {
        let activity = BackgroundActivity()
        ProcessInfo.processInfo.performExpiringActivity(withReason: reason) { expired in
            if expired {
                GrooAuthLog.signin.notice("refresh: background activity expired, cancelling the refresh")
                onExpire()
                // Let the first invocation return now; the cancelled refresh
                // releases the lock on its way out.
                activity.finished.signal()
            } else {
                activity.finished.wait()
            }
        }
        return activity
    }

    func end() { finished.signal() }
    #endif
}
