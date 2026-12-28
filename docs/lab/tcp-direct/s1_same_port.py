#!/usr/bin/env python3
"""S1 spike: can a TCP listener and an outbound connect() share one local port?

Reproduces the bind pattern planned for the TCP hole-punch engine
(docs/tcp-direct-design.md §2.4 / §5 S1):

    listener  = socket(); SO_REUSEADDR; SO_REUSEPORT(unix); bind(0.0.0.0:P); listen()
    connector = socket(); SO_REUSEADDR; SO_REUSEPORT(unix); bind(0.0.0.0:P); connect(target)

Scenarios
  A self_connect       one host: listener on P, connect from P to 127.0.0.1:P (degenerate)
  B to_other_server    listener on P stays alive while a socket bound to P
                       connects to an unrelated server on another port; then a
                       third socket connects *to* P and must be accepted
  C simultaneous_open  two peers on distinct loopback addresses (127.0.0.2 /
                       127.0.0.3), each listening on its own port and dialing
                       the other from that same port, both directions at once
  D reuse_addr_off     connect socket bound to P without SO_REUSEADDR
  E sequential         A dials B from PA (B accepts on PB), then B dials A from
                       PB while B's listener stays up

Run on Linux and Windows; exit code 0 when every probe reports its result
(individual failures are printed, not fatal).
"""

import errno
import socket
import sys
import threading
import time

IS_WINDOWS = sys.platform == "win32"
PEER_A = "127.0.0.2"
PEER_B = "127.0.0.3"


def _reuse_port_available() -> bool:
    return hasattr(socket, "SO_REUSEPORT") and not IS_WINDOWS


def make_listener(bind_ip: str = "0.0.0.0", port: int = 0) -> tuple[socket.socket, int]:
    """Bind a listener; port=0 lets the OS pick and returns the real port."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if _reuse_port_available():
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    sock.bind((bind_ip, port))
    sock.listen(16)
    sock.settimeout(0.2)
    return sock, sock.getsockname()[1]


def make_connector(
    local_port: int,
    bind_ip: str = "0.0.0.0",
    reuse_addr: bool = True,
    reuse_port: bool = True,
) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if reuse_addr:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if reuse_port and _reuse_port_available():
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    sock.bind((bind_ip, local_port))
    sock.settimeout(1.0)
    return sock


def accept_once(listener: socket.socket, deadline: float):
    while time.time() < deadline:
        try:
            conn, addr = listener.accept()
            conn.close()
            return addr
        except socket.timeout:
            continue
        except OSError as exc:
            return f"accept error: {exc}"
    return None


def describe(label: str, fn) -> None:
    try:
        result = fn()
    except OSError as exc:
        result = f"OSError {exc.errno} ({errno.errorcode.get(exc.errno, '?')}): {exc}"
    print(f"  {label}: {result}")


def scenario_a() -> None:
    print("A self_connect: listener on P, connect from P to 127.0.0.1:P")
    listener, port = make_listener()

    def run():
        connector = make_connector(port)
        try:
            connector.connect(("127.0.0.1", port))
            return "connect ok"
        finally:
            connector.close()

    describe("connect from same port", run)
    print(f"  listener accepted: {accept_once(listener, time.time() + 0.6)}")
    listener.close()


def scenario_b() -> None:
    print("B to_other_server: listener keeps P while a socket bound to P dials another server")
    listener, port = make_listener()
    server, server_port = make_listener()

    accepted_server = []
    server_thread = threading.Thread(
        target=lambda: accepted_server.append(accept_once(server, time.time() + 2.0)),
        daemon=True,
    )
    server_thread.start()

    connector = None

    def run():
        nonlocal connector
        connector = make_connector(port)
        connector.connect(("127.0.0.1", server_port))
        return f"connect ok, local={connector.getsockname()}"

    describe("outbound connect bound to listener port", run)
    server_thread.join(timeout=2.5)
    print(f"  unrelated server accepted: {accepted_server}")

    def inbound():
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client.settimeout(1.0)
        client.connect(("127.0.0.1", port))
        client.close()
        return "inbound connect ok"

    describe("third socket connects to listener on P", inbound)
    print(f"  listener accepted: {accept_once(listener, time.time() + 0.6)}")
    if connector is not None:
        connector.close()
    listener.close()
    server.close()


def scenario_c() -> None:
    print(
        f"C simultaneous_open: peers {PEER_A}/{PEER_B} listen on PA/PB and dial each other from PA/PB"
    )
    listener_a, port_a = make_listener()
    listener_b, port_b = make_listener()
    results = {}

    def dialer(name: str, local_port: int, target_ip: str, target_port: int) -> None:
        def run():
            connector = make_connector(local_port)
            try:
                connector.connect((target_ip, target_port))
                return f"connect ok, local={connector.getsockname()}"
            finally:
                connector.close()

        try:
            results[name] = run()
        except OSError as exc:
            results[name] = f"OSError {exc.errno} ({errno.errorcode.get(exc.errno, '?')}): {exc}"

    thread_a = threading.Thread(
        target=dialer, args=("a->b", port_a, PEER_B, port_b), daemon=True
    )
    thread_b = threading.Thread(
        target=dialer, args=("b->a", port_b, PEER_A, port_a), daemon=True
    )
    thread_a.start()
    thread_b.start()
    thread_a.join(timeout=3.0)
    thread_b.join(timeout=3.0)
    print(f"  a->b: {results.get('a->b')}")
    print(f"  b->a: {results.get('b->a')}")
    print(f"  listener_a accepted: {accept_once(listener_a, time.time() + 0.6)}")
    print(f"  listener_b accepted: {accept_once(listener_b, time.time() + 0.6)}")
    listener_a.close()
    listener_b.close()


def scenario_d() -> None:
    print("D reuse_addr_off: connector bound to P without SO_REUSEADDR")
    listener, port = make_listener()

    def run():
        connector = make_connector(port, reuse_addr=False, reuse_port=True)
        try:
            connector.connect(("127.0.0.1", port))
            return "connect ok"
        finally:
            connector.close()

    describe("connect from same port (no SO_REUSEADDR)", run)
    listener.close()


def scenario_e() -> None:
    print("E sequential: A dials B from PA (B accepts on PB), then B dials A from PB")
    listener_a, port_a = make_listener()
    listener_b, port_b = make_listener()

    holder = {}

    def dial_from_a():
        connector = make_connector(port_a)
        holder["a"] = connector
        connector.connect((PEER_B, port_b))
        return f"connect ok, local={connector.getsockname()}"

    describe("A connect from PA to B:PB", dial_from_a)
    print(f"  listener_b accepted: {accept_once(listener_b, time.time() + 0.6)}")

    def dial_from_b():
        connector = make_connector(port_b)
        holder["b"] = connector
        connector.connect((PEER_A, port_a))
        return f"connect ok, local={connector.getsockname()}"

    describe("B connect from PB to A:PA (listener_b still up)", dial_from_b)
    print(f"  listener_a accepted: {accept_once(listener_a, time.time() + 0.6)}")
    for sock in holder.values():
        sock.close()
    listener_a.close()
    listener_b.close()


def main() -> int:
    print(
        f"platform={sys.platform} python={sys.version.split()[0]} "
        f"reuse_port={_reuse_port_available()}"
    )
    scenario_a()
    scenario_b()
    scenario_c()
    scenario_d()
    scenario_e()
    return 0


if __name__ == "__main__":
    sys.exit(main())
