import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// An exclusive lock shared by every process that opens the same file: an app
/// and its extensions, given a path in their common App Group container.
///
/// It is a `flock(2)` lock, so the kernel drops it when the holder's file
/// descriptor closes — including when the process dies. A crashed holder never
/// leaves it stuck.
///
/// Acquisition POLLS with `LOCK_NB` between cancellable sleeps rather than
/// blocking in `flock(LOCK_EX)` on a dedicated thread. Both keep Swift
/// concurrency's threads free; polling also means a waiter holds nothing while
/// it waits. A thread blocked in `flock` can be granted the lock at any moment,
/// including after iOS has suspended its process, and a suspended process
/// holding a lock in a shared container is what iOS kills with 0xdead10cc — and
/// until it is killed, every other process waits on it. A poller in a suspended
/// process does not run, so it cannot be granted anything. Cancellation is
/// prompt for the same reason, where a blocked `flock` cannot be interrupted.
public struct CrossProcessLock: Sendable {
    public let url: URL
    /// How long `withLock` waits before giving up with `.transport`.
    let timeout: Duration
    let pollInterval: Duration

    public init(url: URL) {
        self.init(url: url, timeout: .seconds(60), pollInterval: .milliseconds(20))
    }

    init(url: URL, timeout: Duration, pollInterval: Duration) {
        self.url = url
        self.timeout = timeout
        self.pollInterval = pollInterval
    }

    /// Runs `body` while holding the lock. The lock is released and the file
    /// closed on every exit: a return, a throw, or cancellation (which reaches
    /// here as one of the two). A task cancelled while still waiting throws
    /// `CancellationError` without running `body`. `onRelease` runs once the
    /// lock is released and the file closed — only if it was acquired.
    public func withLock<T>(
        isolation: isolated (any Actor)? = #isolation,
        onRelease: (@Sendable () -> Void)? = nil,
        _ body: () async throws -> T
    ) async throws -> T {
        let fd = try await acquire()
        defer {
            flock(fd, LOCK_UN)
            close(fd)
            onRelease?()
        }
        return try await body()
    }

    private func acquire() async throws -> Int32 {
        try? FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        let fd = open(url.path, O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        guard fd >= 0 else {
            throw GrooAuthError.transport("refresh lock: open failed errno=\(errno)")
        }
        let deadline = ContinuousClock.now.advanced(by: timeout)
        while true {
            if flock(fd, LOCK_EX | LOCK_NB) == 0 {
                if Task.isCancelled {
                    flock(fd, LOCK_UN)
                    close(fd)
                    throw CancellationError()
                }
                return fd
            }
            let err = errno
            if err == EINTR { continue }
            guard err == EWOULDBLOCK else {
                close(fd)
                throw GrooAuthError.transport("refresh lock: flock failed errno=\(err)")
            }
            guard ContinuousClock.now < deadline else {
                close(fd)
                throw GrooAuthError.transport("refresh lock: still held by another process after \(timeout)")
            }
            do {
                try await Task.sleep(for: pollInterval)
            } catch {
                close(fd)
                throw error
            }
        }
    }
}
