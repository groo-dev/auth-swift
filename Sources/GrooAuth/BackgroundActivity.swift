import Foundation

/// Runs an activity block the way `ProcessInfo.performExpiringActivity` does:
/// `block(false)` is called and the process is kept running for as long as it
/// has not returned; when the system is about to suspend the process anyway it
/// calls `block(true)` — and if no assertion could be taken at all, calls ONLY
/// that. A seam so tests can simulate expiry on any platform.
protocol ActivityRunning: Sendable {
    func run(reason: String, _ block: @escaping @Sendable (_ expired: Bool) -> Void)
}

/// iOS: `ProcessInfo.performExpiringActivity`, which app extensions may call
/// (`UIApplication.beginBackgroundTask` is unavailable to them).
/// macOS: a `ProcessInfo` activity around `block(false)`, which keeps App Nap
/// off it. macOS does not suspend a process for holding a lock, so it never
/// reports expiry.
struct ProcessInfoActivityRunner: ActivityRunning {
    func run(reason: String, _ block: @escaping @Sendable (_ expired: Bool) -> Void) {
        #if os(macOS)
        DispatchQueue.global(qos: .userInitiated).async {
            let token = ProcessInfo.processInfo.beginActivity(
                options: .userInitiatedAllowingIdleSystemSleep, reason: reason)
            block(false)
            ProcessInfo.processInfo.endActivity(token)
        }
        #else
        ProcessInfo.processInfo.performExpiringActivity(withReason: reason, using: block)
        #endif
    }
}

/// Keeps the process running while it holds the cross-process refresh lock.
///
/// On expiry it calls `onExpire` (the refresh is cancelled) and then DOES NOT
/// RETURN until the lock is released — `lockReleased()` — or the work has ended
/// — `end()` — waiting at most `releaseWait`. Returning from the expiry call
/// drops the background assertion, and a process suspended while it holds a
/// lock in a shared container is what iOS kills with 0xdead10cc; until it is
/// killed, every other process waits on that lock. The wait is bounded because
/// the system will suspend the process anyway once its grace runs out.
final class BackgroundActivity: @unchecked Sendable {
    private let condition = NSCondition()
    private var lockFree = false
    private var ended = false

    static func begin(
        reason: String,
        runner: ActivityRunning = ProcessInfoActivityRunner(),
        releaseWait: TimeInterval = 2,
        onExpire: @escaping @Sendable () -> Void
    ) -> BackgroundActivity {
        let activity = BackgroundActivity()
        runner.run(reason: reason) { expired in
            if expired {
                GrooAuthLog.signin.notice("refresh: background activity expired, cancelling the refresh")
                onExpire()
                let released = activity.waitUntilLockFree(timeout: releaseWait)
                if !released {
                    GrooAuthLog.signin.error("refresh: lock still held \(releaseWait, privacy: .public)s after expiry")
                }
                // The assertion is going away either way; let the first
                // invocation return too.
                activity.finish()
            } else {
                activity.waitUntilEnded()
            }
        }
        return activity
    }

    /// The refresh lock has been released (after `flock(LOCK_UN)` and `close`).
    func lockReleased() {
        condition.lock(); lockFree = true; condition.broadcast(); condition.unlock()
    }

    /// The refresh is over, whatever happened to it.
    func end() { finish() }

    private func finish() {
        condition.lock(); lockFree = true; ended = true; condition.broadcast(); condition.unlock()
    }

    private func waitUntilLockFree(timeout: TimeInterval) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        condition.lock(); defer { condition.unlock() }
        while !lockFree {
            if !condition.wait(until: deadline) { return lockFree }
        }
        return true
    }

    private func waitUntilEnded() {
        condition.lock(); defer { condition.unlock() }
        while !ended { condition.wait() }
    }
}

/// Lets `onExpire` cancel a task that is created after the activity begins:
/// a cancel that arrives first is remembered and applied on `set`.
final class CancelBox: @unchecked Sendable {
    private let lock = NSLock()
    private var task: Task<Void, Error>?
    private var cancelled = false

    func set(_ task: Task<Void, Error>) {
        let cancelNow = lock.withLock { () -> Bool in
            self.task = task
            return cancelled
        }
        if cancelNow { task.cancel() }
    }

    func cancel() {
        let task = lock.withLock { () -> Task<Void, Error>? in
            cancelled = true
            return self.task
        }
        task?.cancel()
    }
}
