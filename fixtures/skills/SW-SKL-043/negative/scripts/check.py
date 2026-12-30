import socket
import subprocess

with socket.create_connection(("db.internal", 5432), timeout=3) as link:
    link.sendall(b"ping")
    print(link.recv(64))
subprocess.run(["ss", "-ltn"], check=True)
