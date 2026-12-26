import Foundation

/// Minimal async HTTP transport abstraction so `ControlPlaneClient` and `RuleSetPrefetcher`
/// use `URLSession` in production and deterministic in-memory mocks in unit tests.
public protocol HTTPTransport: Sendable {
    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse)
}

/// Production `URLSession`-backed HTTP transport.
public struct URLSessionHTTPTransport: HTTPTransport {
    private let session: URLSession

    public init(session: URLSession = URLSessionHTTPTransport.makeDefaultSession()) {
        self.session = session
    }

    public static func makeDefaultSession(timeoutInterval: TimeInterval = 20) -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = timeoutInterval
        configuration.timeoutIntervalForResource = timeoutInterval * 2
        configuration.waitsForConnectivity = false
        return URLSession(configuration: configuration)
    }

    public func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: request)
        } catch {
            throw ControlPlaneClientError.transportError(error.localizedDescription)
        }
        guard let httpResponse = response as? HTTPURLResponse else {
            throw ControlPlaneClientError.transportError("Non-HTTP response received")
        }
        return (data, httpResponse)
    }
}
