#!/usr/bin/python3
"""Probe only the current sandbox's IPv4 loopback listener."""
import select
import socket
import sys


# Startups commonly finish in the first 100 ms. Shorten the first three sleeps
# and distribute the difference over the later attempts, keeping the final
# attempt, all 30 socket timeouts, and the complete 3-second sleep allowance.
RETRY_DELAYS_MS = (25, 50, 75) + (106,) * 25 + (100, 100)


def is_ready(exit_fd, port=10808, delays=RETRY_DELAYS_MS):
    exited = select.poll()
    exited.register(exit_fd, select.POLLIN)
    for delay_ms in delays:
        if exited.poll(0):
            return False
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.1)
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return not exited.poll(0)
        # Wake immediately if this exact process exits during the retry wait.
        if exited.poll(delay_ms):
            return False
    return False


if __name__ == "__main__":
    delays = (25, 50, 75, 0) if sys.argv[2:] == ["--early"] else RETRY_DELAYS_MS
    print("ready" if is_ready(int(sys.argv[1]), delays=delays) else "closed")

