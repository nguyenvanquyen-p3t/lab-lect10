"""Small newline-JSON TCP helpers, shared by server and client processes."""

import json
import socket
import socketserver
import threading


def read(stream):
    line = stream.readline(262144)
    if not line:
        raise ConnectionError("TCP connection closed.")
    data = json.loads(line)
    if not isinstance(data, dict):
        raise ValueError("JSON object required.")
    return data


class Peer:
    def __init__(self, connection):
        self.connection = connection
        self.lock = threading.Lock()

    def send(self, message):
        with self.lock:
            self.connection.sendall((json.dumps(message) + "\n").encode("utf-8"))


def rpc(address, message):
    with socket.create_connection(address, timeout=2) as connection:
        connection.settimeout(10)
        Peer(connection).send(message)
        with connection.makefile("rb") as stream:
            result = read(stream)
    if "error" in result:
        raise ValueError(result["error"])
    return result


class TCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    block_on_close = False
