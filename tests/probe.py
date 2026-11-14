"""Network probe run from a separate node in the NixOS VM test."""

import asyncio
import socket
import urllib.request

import asyncssh


async def main():
    with urllib.request.urlopen(
        "http://decoy:8080/wp-login.php", data=b"log=root&pwd=intrusion", timeout=10
    ) as response:
        assert b"WordPress" in response.read()
    with socket.create_connection(("decoy", 6379), timeout=10) as connection:
        connection.sendall(b"CONFIG SET dir /root\r\n")
        assert connection.recv(100) == b"+OK\r\n"
    with socket.create_connection(("decoy", 2121), timeout=10) as connection:
        assert b"vsFTPd" in connection.recv(100)
        connection.sendall(b"USER anonymous\r\n")
        assert connection.recv(100).startswith(b"331")
    async with asyncssh.connect(
        "decoy", username="root", password="intrusion", known_hosts=None
    ) as connection:
        result = await connection.run("touch /tmp/attacker-marker", check=True)
        assert result.exit_status == 0
        result = await connection.run("cat /etc/hostname", check=True)
        assert "decoy" not in result.stdout


if __name__ == "__main__":
    asyncio.run(main())
