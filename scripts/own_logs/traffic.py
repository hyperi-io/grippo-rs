"""Deterministic traffic for the servers scripts/own_logs.py starts.

Runs in the client container as `python3 /traffic.py <phase>`, where the phase
is `aliases`, `server` or `web`. The same calls in the same order every run, from
addresses in the RFC 5737 and RFC 3849 ranges.
"""

import base64
import logging
import socket
import subprocess
import sys
import time
from collections.abc import Sequence

log = logging.getLogger("traffic")

# The last octet of each server on every network.
MAIL, HTTPD, NGINX = 2, 3, 4
NETS = ("192.0.2.", "198.51.100.", "203.0.113.", "2001:db8:a::")
PASSWORDS = {
    "alice": "Wonderland-2026",
    "bob": "Builder-2026",
    "carol": "Gardener-2026",
}
KEY = "/root/.ssh/id_ed25519"

FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
IPHONE = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1"
)
AGENTS = (
    FIREFOX,
    IPHONE,
    "curl/8.14.1",
    "python-requests/2.32.3",
    "Googlebot/2.1 (+http://www.google.com/bot.html)",
    "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)",
    "sqlmap/1.8.5#stable (https://sqlmap.org)",
    "Nikto/2.5.0",
    "() { :;}; /bin/ping -c 1 192.0.2.99",
)


def src(net: int, n: int) -> str:
    """The n-th client address on a network, 1 to 9."""
    return f"{NETS[net]}{10 + n}"


def dst(net: int, host: int) -> str:
    return f"{NETS[net]}{host}"


def run(cmd: Sequence[str], timeout: float = 30) -> str:
    """Run a command and return its output, whatever its exit status."""
    try:
        done = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        log.warning("timed out: %s", " ".join(cmd[:6]))
        return ""
    return done.stdout + done.stderr


def add_aliases() -> None:
    """Give the client nine more addresses on each network it sits on."""
    for line in run(["ip", "-o", "addr", "show"]).splitlines():
        parts = line.split()
        device, cidr = parts[1], parts[3]
        ip, _, plen = cidr.partition("/")
        for net in NETS:
            if ip == f"{net}10":
                for n in range(1, 10):
                    run(["ip", "addr", "add", f"{net}{10 + n}/{plen}", "dev", device])


def converse(
    source: str,
    host: str,
    port: int,
    lines: Sequence[bytes],
    *,
    close_early: bool = False,
    pause: float = 0.15,
) -> bytes:
    """Open a TCP connection from `source`, send each line and read the replies."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    seen = b""
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.settimeout(5)
        s.bind((source, 0))
        s.connect((host, port))
        try:
            for line in [None, *lines]:
                if line is not None:
                    s.sendall(line)
                time.sleep(pause)
                s.settimeout(0.4)
                try:
                    seen += s.recv(65536)
                except TimeoutError:
                    pass
                s.settimeout(5)
            if close_early:
                s.shutdown(socket.SHUT_RDWR)
        except OSError as e:
            log.info("%s:%d closed the connection: %s", host, port, e)
    return seen


def crlf(*lines: str) -> list[bytes]:
    return [line.encode() + b"\r\n" for line in lines]


def ssh(
    source: str,
    host: str,
    user: str,
    password: str | None = None,
    *,
    key: bool = False,
    prompts: int = 1,
    command: str = "true",
) -> str:
    options = [
        "-b", source,
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "LogLevel=ERROR",
        "-o", "ConnectTimeout=10",
        "-o", f"NumberOfPasswordPrompts={prompts}",
    ]  # fmt: skip
    target = f"{user}@{host}"
    if key:
        cmd = ["ssh", "-i", KEY, "-o", "BatchMode=yes", *options, target, command]
    elif password is None:
        cmd = ["ssh", "-o", "BatchMode=yes", *options, target, command]
    else:
        cmd = [
            "sshpass", "-p", password, "ssh",
            "-o", "PubkeyAuthentication=no",
            *options, target, command,
        ]  # fmt: skip
    return run(cmd, timeout=40)


def ssh_traffic() -> None:
    mail = [dst(n, MAIL) for n in range(4)]
    for n, user in enumerate(("alice", "bob", "carol", "alice")):
        ssh(src(n, 1), mail[n], user, PASSWORDS[user])
    ssh(src(0, 2), mail[0], "alice", key=True)
    ssh(src(3, 2), mail[3], "alice", key=True, command="id")
    # Wrong passwords for real users, then too many failures in one connection.
    ssh(src(0, 3), mail[0], "alice", "letmein")
    ssh(src(1, 3), mail[1], "bob", "hunter2")
    ssh(src(2, 3), mail[2], "carol", "carol", prompts=3)
    ssh(src(0, 3), mail[0], "root", "toor")
    # Names a scanner tries.
    names = ("oracle", "admin", "test", "ubuntu", "postgres", "git", "pi", "user")
    for n, user in enumerate(names):
        ssh(src(n % 4, 4 + n % 3), mail[n % 4], user, "password123", prompts=2)
    ssh(src(0, 7), mail[0], "admin")
    ssh(src(1, 7), mail[1], "carol")
    # Connections that never authenticate.
    converse(src(0, 8), mail[0], 22, [], close_early=True)
    converse(src(1, 8), mail[1], 22, crlf("GET / HTTP/1.0", ""))
    converse(src(2, 8), mail[2], 22, crlf("SSH-1.5-OldClient"))
    converse(src(0, 9), mail[0], 22, [], pause=12)
    converse(src(1, 9), mail[1], 22, [], pause=12)


def smtp(
    source: str, host: str, lines: Sequence[str], *, close_early: bool = False
) -> bytes:
    return converse(source, host, 25, crlf(*lines), close_early=close_early)


def plain(user: str, password: str) -> str:
    return "AUTH PLAIN " + base64.b64encode(f"\0{user}\0{password}".encode()).decode()


def mail_traffic() -> None:
    body = ["Subject: status", "From: sender@example.org", "", "All quiet.", "."]
    mail = [dst(n, MAIL) for n in range(4)]
    helo = "EHLO client.example.org"
    sender = "MAIL FROM:<sender@example.org>"
    # Delivered to a local mailbox, from each network.
    for n, rcpt in enumerate(("alice", "bob", "carol", "alice")):
        data = [helo, sender, f"RCPT TO:<{rcpt}@example.com>", "DATA", *body, "QUIT"]
        smtp(src(n, 1), mail[n], data)
    # Rejected at RCPT: no such user, relaying for a stranger, a sender with no domain.
    smtp(src(0, 2), mail[0], [helo, sender, "RCPT TO:<dave@example.com>", "QUIT"])
    smtp(src(1, 2), mail[1], [helo, sender, "RCPT TO:<someone@example.net>", "QUIT"])
    smtp(
        src(2, 2),
        mail[2],
        [helo, "MAIL FROM:<sender>", "RCPT TO:<alice@example.com>", "QUIT"],
    )
    smtp(src(3, 2), mail[3], [helo, sender, "RCPT TO:<eve@example.com>", "QUIT"])
    # Rejected HELO, no HELO, and connections dropped part way.
    smtp(
        src(0, 3),
        mail[0],
        ["HELO localhost", sender, "RCPT TO:<alice@example.com>", "QUIT"],
    )
    smtp(src(1, 3), mail[1], [sender, "QUIT"])
    smtp(
        src(2, 3),
        mail[2],
        [helo, sender, "RCPT TO:<alice@example.com>"],
        close_early=True,
    )
    smtp(
        src(0, 4),
        mail[0],
        [helo, sender, "RCPT TO:<bob@example.com>", "DATA", "Subject: cut off"],
        close_early=True,
    )
    smtp(
        src(1, 4),
        mail[1],
        [helo, "VRFY alice@example.com", "NOOP", "RSET", "HELP", "BOGUS", "QUIT"],
    )
    # An alias to a user who does not exist bounces, and the bounce has nowhere to go.
    smtp(
        src(0, 5),
        mail[0],
        [helo, sender, "RCPT TO:<ghost@example.com>", "DATA", *body, "QUIT"],
    )
    # A login that works relays to a domain that does not resolve, so the mail is deferred.
    relay = [
        helo,
        plain("alice", PASSWORDS["alice"]),
        "MAIL FROM:<alice@example.com>",
        "RCPT TO:<partner@unreachable.example.net>",
        "DATA",
        *body,
        "QUIT",
    ]
    smtp(src(1, 5), mail[1], relay)
    # Logins that fail.
    smtp(
        src(2, 5),
        mail[2],
        [helo, plain("alice", "letmein"), plain("bob", "hunter2"), "QUIT"],
    )
    smtp(src(3, 5), mail[3], [helo, plain("admin", "admin"), "QUIT"])


def imap_pop_traffic() -> None:
    mail = [dst(n, MAIL) for n in range(4)]
    for n in range(4):
        converse(
            src(n, 6),
            mail[n],
            143,
            crlf('a1 LOGIN alice "Wonderland-2026"', "a2 SELECT INBOX", "a3 LOGOUT"),
        )
    converse(
        src(0, 7),
        mail[0],
        143,
        crlf('a1 LOGIN bob "Builder-2026"', 'a2 LIST "" "*"', "a3 LOGOUT"),
    )
    converse(src(1, 7), mail[1], 143, crlf('a1 LOGIN alice "letmein"', "a2 LOGOUT"))
    converse(src(2, 7), mail[2], 143, crlf('a1 LOGIN mallory "letmein"', "a2 LOGOUT"))
    converse(
        src(3, 7),
        mail[3],
        143,
        crlf('a1 LOGIN carol "hunter2"', 'a2 LOGIN carol "hunter3"', "a3 LOGOUT"),
    )
    converse(src(0, 8), mail[0], 143, [], close_early=True)
    converse(
        src(0, 6), mail[0], 110, crlf("USER bob", "PASS Builder-2026", "STAT", "QUIT")
    )
    converse(src(1, 6), mail[1], 110, crlf("USER bob", "PASS letmein", "QUIT"))
    converse(src(2, 6), mail[2], 110, crlf("USER nobody", "PASS x", "QUIT"))


def dig(server: str, source: str, name: str, kind: str, *extra: str) -> None:
    run(["dig", f"@{server}", "-b", source, name, kind, "+time=2", "+tries=1", *extra])


def dns_traffic() -> None:
    mail = [dst(n, MAIL) for n in range(4)]
    queries = (
        ("example.com", "A"), ("mail.example.com", "AAAA"), ("example.com", "MX"),
        ("example.com", "TXT"), ("www.example.com", "A"), ("missing.example.com", "A"),
        ("example.org", "A"), ("example.net", "MX"), ("example.com", "ANY"),
    )  # fmt: skip
    for i, (name, kind) in enumerate(queries):
        dig(mail[i % 4], src(i % 4, 1), name, kind)
    dig(mail[1], src(1, 2), "example.com", "A")
    dig(mail[2], src(2, 2), "example.com", "SOA")
    dig(mail[0], src(0, 2), "version.bind", "TXT", "-c", "CH")
    dig(mail[0], src(0, 3), "example.com", "AXFR")
    dig(mail[3], src(3, 2), "-x", "192.0.2.2")


def ftp_traffic() -> None:
    mail = [dst(n, MAIL) for n in range(4)]
    for who, net in (("alice", 0), ("bob", 3)):
        host = f"[{mail[net]}]" if net == 3 else mail[net]
        base = ["curl", "-sS", "--max-time", "15", "--interface", src(net, 6)]
        creds = f"{who}:{PASSWORDS[who]}"
        run([*base, "-u", creds, f"ftp://{host}/", "-o", "/dev/null"])
        run([*base, "-u", creds, "-T", "/etc/hostname", f"ftp://{host}/upload.txt"])
    converse(src(1, 6), mail[1], 21, crlf("USER alice", "PASS letmein", "QUIT"))
    converse(src(2, 6), mail[2], 21, crlf("USER root", "PASS toor", "QUIT"))
    converse(
        src(0, 7), mail[0], 21, crlf("USER anonymous", "PASS guest@example.org", "QUIT")
    )
    converse(src(0, 8), mail[0], 21, [], close_early=True)


def get(
    source: str,
    host: str,
    path: str,
    *,
    agent: str = FIREFOX,
    referer: str | None = None,
    user: str | None = None,
    method: str | None = None,
    data: str | None = None,
    raw_path: bool = False,
) -> None:
    target = f"http://[{host}]{path}" if ":" in host else f"http://{host}{path}"
    cmd = [
        "curl",
        "-sS",
        "-o",
        "/dev/null",
        "--max-time",
        "10",
        "--interface",
        source,
        "-A",
        agent,
    ]
    if referer:
        cmd += ["-e", referer]
    if user:
        cmd += ["-u", user]
    if method:
        cmd += ["-X", method]
    if data:
        cmd += ["-d", data]
    if raw_path:
        cmd.append("--path-as-is")
    run([*cmd, target], timeout=20)


def web_traffic() -> None:
    pages = (
        "/", "/about.html", "/missing.html", "/robots.txt", "/favicon.ico", "/index.html?x=1&y=2",
        "/phpmyadmin/index.php", "/wp-login.php", "/.env", "/old/page", "/cgi-bin/hello.sh",
        "/admin/", "/index.php?id=1%27%20OR%201=1--",
    )  # fmt: skip
    referers = (
        None,
        "https://www.example.org/start",
        "https://search.example.net/?q=example",
    )
    for host in (HTTPD, NGINX):
        servers = [dst(n, host) for n in range(4)]
        for i, page in enumerate(pages):
            for k in range(2):
                n = (i + k) % 4
                agent = AGENTS[(i + 3 * k) % len(AGENTS)]
                get(
                    src(n, 1 + (i + k) % 5),
                    servers[n],
                    page,
                    agent=agent,
                    referer=referers[(i + k) % 3],
                )
        get(src(0, 6), servers[0], "/../../etc/passwd", raw_path=True)
        get(src(1, 6), servers[1], "/%2e%2e/%2e%2e/etc/passwd", raw_path=True)
        get(src(2, 6), servers[2], "/", method="HEAD")
        get(src(3, 6), servers[3], "/", method="OPTIONS")
        get(src(0, 6), servers[0], "/index.html", method="POST", data="name=alice&q=1")
        get(src(1, 6), servers[1], "/cgi-bin/hello.sh", agent=AGENTS[-1])
        get(src(2, 6), servers[2], "/cgi-bin/hello.sh", method="POST", data="a=1")
    httpd = [dst(n, HTTPD) for n in range(4)]
    nginx = [dst(n, NGINX) for n in range(4)]
    # httpd: basic auth, a denied directory, a script that fails or is missing.
    get(src(0, 7), httpd[0], "/protected/")
    get(src(1, 7), httpd[1], "/protected/", user="alice:letmein")
    get(src(2, 7), httpd[2], "/protected/", user="mallory:letmein")
    get(src(0, 7), httpd[0], "/protected/", user="alice:Wonderland-2026")
    get(src(3, 7), httpd[3], "/protected/", user="alice:Wonderland-2026")
    get(src(0, 8), httpd[0], "/private/secret.html")
    get(src(1, 8), httpd[1], "/cgi-bin/crash.sh")
    get(src(2, 8), httpd[2], "/cgi-bin/missing.sh")
    # nginx: basic auth, a denied location, upstreams that are down, and a burst over the limit.
    get(src(0, 7), nginx[0], "/admin/")
    get(src(1, 7), nginx[1], "/admin/", user="alice:letmein")
    get(src(2, 7), nginx[2], "/admin/", user="alice:Wonderland-2026")
    get(src(0, 8), nginx[0], "/secret/")
    get(src(1, 8), nginx[1], "/api/orders")
    get(src(2, 8), nginx[2], "/dead/orders")
    for _ in range(8):
        get(src(0, 9), nginx[0], "/limited/", agent="python-requests/2.32.3")
    for _ in range(5):
        get(src(3, 9), nginx[3], "/limited/", agent="python-requests/2.32.3")
    # Requests a browser does not send.
    huge = b"GET /" + b"A" * 9000 + b" HTTP/1.1\r\nHost: web.example.com\r\n\r\n"
    probes = (
        b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03",
        b"GET / HTTP/9.9\r\nHost: web.example.com\r\n\r\n",
        b"FOO / HTTP/1.1\r\nHost: web.example.com\r\n\r\n",
        b"GET /\r\n\r\n",
        b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
        b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET / HTTP/1.1\r\nBad Header Line\r\nHost: web.example.com\r\n\r\n",
        b"GET /%00 HTTP/1.1\r\nHost: web.example.com\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: web.example.com\r\n",
        huge,
    )
    for host in (HTTPD, NGINX):
        for i, probe in enumerate(probes):
            converse(src(i % 4, 5), dst(i % 4, host), 80, [probe], close_early=True)


def server_traffic() -> None:
    ssh_traffic()
    mail_traffic()
    imap_pop_traffic()
    dns_traffic()
    ftp_traffic()


def main(argv: Sequence[str]) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(encoding="utf-8", errors="replace")
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    phases = {"aliases": add_aliases, "server": server_traffic, "web": web_traffic}
    if len(argv) != 2 or argv[1] not in phases:
        log.error("usage: traffic.py aliases|server|web")
        return 2
    phases[argv[1]]()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
