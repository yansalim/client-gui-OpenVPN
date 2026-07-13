import Foundation
#if canImport(Darwin)
    import Darwin
#endif

/// Wrapper fino sobre sockets unix POSIX (bind/listen/accept/read/write via
/// Darwin). Usado em vez de Network.framework porque o desenho do
/// VPNManager precisa de um accept com timeout cancelável (checando uma
/// flag de parada a cada 0,5s, igual à versão Python com
/// `listener.settimeout(0.5)`) e de leitura linha a linha bloqueante — os
/// dois mapeiam direto em chamadas POSIX, sem a máquina de estados baseada
/// em callbacks do Network.framework.

public enum UnixSocketError: Error, LocalizedError {
    case socketCreationFailed(String)
    case pathTooLong(String)
    case bindFailed(String)
    case chmodFailed(String)
    case listenFailed(String)

    public var errorDescription: String? {
        switch self {
        case .socketCreationFailed(let msg): return "Falha ao criar socket: \(msg)"
        case .pathTooLong(let path): return "Caminho de socket longo demais: \(path)"
        case .bindFailed(let msg): return "Falha ao vincular o socket: \(msg)"
        case .chmodFailed(let msg): return "Falha ao ajustar permissões do socket: \(msg)"
        case .listenFailed(let msg): return "Falha ao escutar no socket: \(msg)"
        }
    }
}

private func errnoMessage() -> String {
    String(cString: strerror(errno))
}

/// Cria, vincula e coloca em modo de escuta um socket unix no caminho dado.
/// Devolve o file descriptor do listener (chmod 0600 já aplicado).
func makeUnixListener(at path: String) throws -> Int32 {
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { throw UnixSocketError.socketCreationFailed(errnoMessage()) }

    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let pathBytes = Array(path.utf8)
    let capacity = MemoryLayout.size(ofValue: addr.sun_path)
    guard pathBytes.count < capacity else {
        close(fd)
        throw UnixSocketError.pathTooLong(path)
    }

    withUnsafeMutableBytes(of: &addr.sun_path) { raw in
        let buffer = raw.bindMemory(to: Int8.self)
        for (index, byte) in pathBytes.enumerated() {
            buffer[index] = Int8(bitPattern: byte)
        }
        buffer[pathBytes.count] = 0
    }

    let addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
    let bindResult = withUnsafePointer(to: &addr) { pointer -> Int32 in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPtr in
            bind(fd, sockaddrPtr, addrLen)
        }
    }
    guard bindResult == 0 else {
        let message = errnoMessage()
        close(fd)
        throw UnixSocketError.bindFailed(message)
    }

    guard chmod(path, 0o600) == 0 else {
        let message = errnoMessage()
        close(fd)
        throw UnixSocketError.chmodFailed(message)
    }

    guard listen(fd, 1) == 0 else {
        let message = errnoMessage()
        close(fd)
        throw UnixSocketError.listenFailed(message)
    }

    return fd
}

/// `poll()` no fd por até `timeoutMillis`. Devolve true se há uma conexão
/// pronta para `accept()`, false em timeout (nunca lança em timeout — é o
/// caminho normal do loop de espera).
func pollReadable(fd: Int32, timeoutMillis: Int32) -> Bool {
    var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
    let result = poll(&pfd, 1, timeoutMillis)
    return result > 0 && (Int32(pfd.revents) & POLLIN) != 0
}
