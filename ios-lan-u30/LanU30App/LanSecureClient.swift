import Foundation
import Network

enum LanExchangeResult: Equatable {
    case http(Int, Data, String?)
    case handshakeFailed
    case unreachable
}

/// Opens one TCP connection, finishes Noise, then exchanges a single HTTP/1.1 request.
/// A failed handshake closes the socket. There is no plaintext retry.
enum LanSecureClient {
    static func roundTrip(url: URL, pattern: LanPattern, secret: [UInt8], request: [UInt8]) async -> LanExchangeResult {
        guard url.scheme == "http", let host = url.host, let portNumber = url.port,
              let port = UInt16(exactly: portNumber), RelayPolicy.allowsUnsolicitedHost(host) else {
            return .unreachable
        }
        guard let nwPort = NWEndpoint.Port(rawValue: port) else { return .unreachable }
        let link = TCPLink(host: host, port: nwPort)
        guard await link.ready(timeout: 30) else {
            link.cancel()
            return .unreachable
        }
        let initiator: LanInitiator
        let hello: [UInt8]
        do {
            (initiator, hello) = try LanInitiator.start(pattern: pattern, secret: secret, rng: SystemBytes())
        } catch {
            link.cancel()
            return .handshakeFailed
        }
        guard await link.send(hello) else {
            link.cancel()
            return .unreachable
        }
        let handshakeDeadline = Date().addingTimeInterval(5)
        while !initiator.isReady && Date() < handshakeDeadline {
            switch await link.recv(timeout: handshakeDeadline.timeIntervalSinceNow) {
            case .data(let chunk):
                do {
                    let reply = try initiator.absorb(chunk)
                    if !reply.isEmpty && !(await link.send(reply)) {
                        link.cancel()
                        return .unreachable
                    }
                } catch {
                    link.cancel()
                    return .handshakeFailed
                }
            case .closed, .timeout:
                link.cancel()
                return .handshakeFailed
            }
        }
        guard initiator.isReady, let sealed = try? initiator.seal(request), await link.send(sealed) else {
            link.cancel()
            return .handshakeFailed
        }
        var response = [UInt8]()
        let bodyDeadline = Date().addingTimeInterval(8)
        while Date() < bodyDeadline {
            let remaining = bodyDeadline.timeIntervalSinceNow
            var eof = false
            switch await link.recv(timeout: min(2, max(0.1, remaining))) {
            case .data(let chunk):
                do {
                    _ = try initiator.absorb(chunk)
                    response.append(contentsOf: initiator.takePlaintext())
                } catch {
                    link.cancel()
                    return .handshakeFailed
                }
            case .closed:
                eof = true
                response.append(contentsOf: initiator.takePlaintext())
            case .timeout:
                break
            }
            switch LanHTTP.decode(response, eof: eof) {
            case .complete(let message):
                link.cancel()
                return .http(message.status, Data(message.body), message.contentType)
            case .invalid:
                link.cancel()
                return .handshakeFailed
            case .needMore:
                if eof {
                    link.cancel()
                    return .handshakeFailed
                }
            }
        }
        link.cancel()
        return .handshakeFailed
    }
}

private enum TCPEvent {
    case data([UInt8])
    case closed
    case timeout
}

private final class TCPLink: @unchecked Sendable {
    private let connection: NWConnection
    private let queue = DispatchQueue(label: "lanu30.tcp")
    private let lock = NSLock()
    private var inbound = [UInt8]()
    private var closed = false
    private var receiving = false
    private var signals: [() -> Void] = []

    init(host: String, port: NWEndpoint.Port) {
        connection = NWConnection(host: NWEndpoint.Host(host), port: port, using: .tcp)
    }

    func ready(timeout: TimeInterval) async -> Bool {
        await withCheckedContinuation { continuation in
            let gate = ResumeGate()
            connection.stateUpdateHandler = { [weak self] state in
                switch state {
                case .ready:
                    self?.pump()
                    if gate.claim() { continuation.resume(returning: true) }
                case .failed, .cancelled:
                    if gate.claim() { continuation.resume(returning: false) }
                default:
                    break
                }
            }
            connection.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout) {
                if gate.claim() { continuation.resume(returning: false) }
            }
        }
    }

    func send(_ bytes: [UInt8]) async -> Bool {
        await withCheckedContinuation { continuation in
            connection.send(content: Data(bytes), completion: .contentProcessed { error in
                continuation.resume(returning: error == nil)
            })
        }
    }

    func recv(timeout: TimeInterval) async -> TCPEvent {
        if let immediate = take() { return .data(immediate) }
        if isClosed { return .closed }
        return await withCheckedContinuation { continuation in
            let gate = ResumeGate()
            lock.lock()
            if let immediate = takeLocked() {
                lock.unlock()
                continuation.resume(returning: .data(immediate))
                return
            }
            if closed {
                lock.unlock()
                continuation.resume(returning: .closed)
                return
            }
            signals.append { [weak self] in
                guard let self, gate.claim() else { return }
                continuation.resume(returning: self.snapshot())
            }
            lock.unlock()
            queue.asyncAfter(deadline: .now() + max(0.05, timeout)) {
                guard gate.claim() else { return }
                continuation.resume(returning: .timeout)
            }
        }
    }

    func cancel() {
        connection.cancel()
    }

    private func pump() {
        lock.lock()
        if receiving || closed {
            lock.unlock()
            return
        }
        receiving = true
        lock.unlock()
        connection.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            self.lock.lock()
            self.receiving = false
            if let data, !data.isEmpty { self.inbound.append(contentsOf: Array(data)) }
            if isComplete || error != nil { self.closed = true }
            let pending = self.signals
            self.signals.removeAll()
            self.lock.unlock()
            pending.forEach { $0() }
            if !self.isClosed { self.pump() }
        }
    }

    private func take() -> [UInt8]? {
        lock.lock()
        defer { lock.unlock() }
        return takeLocked()
    }

    private func takeLocked() -> [UInt8]? {
        guard !inbound.isEmpty else { return nil }
        let data = inbound
        inbound.removeAll(keepingCapacity: false)
        return data
    }

    private func snapshot() -> TCPEvent {
        if let data = take() { return .data(data) }
        if isClosed { return .closed }
        return .timeout
    }

    private var isClosed: Bool {
        lock.lock()
        defer { lock.unlock() }
        return closed
    }
}

private final class ResumeGate: @unchecked Sendable {
    private let lock = NSLock()
    private var claimed = false

    func claim() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if claimed { return false }
        claimed = true
        return true
    }
}
