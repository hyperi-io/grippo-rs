# Project:   grippo
# File:      scripts/own_logs.py
# Purpose:   Produce the corpus's own-* sources by running the real server software in containers
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Run sshd, postfix, dovecot, named, vsftpd, httpd, nginx and zookeeper in
containers on internal networks, drive them with scripts/own_logs/traffic.py,
and keep their own log output as the corpus's own-* sources.

Every client and server address is in an RFC 5737 or RFC 3849 range and every
name is under example.com, example.org or example.net, so the output needs no
anonymising. The run stops before it writes anything if a log holds an address
or a name that is not.

Run it against a docker daemon, for example the build host's:

    python3 scripts/own_logs.py --docker "hyperi-ai remote docker -- docker" \\
        --work <an empty directory> --rows rows.toml

The raw logs stay in --work, and --reuse checks and writes them again without
running a container. The traffic is the same every run. Timestamps, process
ids, session ids and host keys change, so a run gives new bytes, and the
committed files are one run's output, held by sha256 in the corpus manifest.
"""

import argparse
import getpass
import gzip
import hashlib
import ipaddress
import logging
import re
import shlex
import socket
import subprocess
import sys
import time
from collections.abc import Sequence
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HERE = ROOT / "scripts" / "own_logs"
CORPUS = ROOT / "crates" / "grippo-bench" / "benches" / "instr" / "fixtures"

log = logging.getLogger("own_logs")

ZOOKEEPER = (
    "zookeeper@sha256:3b6f2194309c5db3314a1c3a27ac6698b3e1145679983782a9402510b8789086"
)
IMAGES = {
    "own-logs-server": "server.Dockerfile",
    "own-logs-client": "client.Dockerfile",
    "own-logs-httpd": "httpd.Dockerfile",
    "own-logs-nginx": "nginx.Dockerfile",
}
NETWORKS = {
    "own-a": ("192.0.2.0/24", "2001:db8:a::/64"),
    "own-b": ("198.51.100.0/24", None),
    "own-c": ("203.0.113.0/24", None),
}
# Each container, its name under example.com and its last address octet.
SERVER, HTTPD, NGINX = 2, 3, 4
ZK_HOSTS = {1: 5, 2: 6, 3: 7}
ZK_SERVERS = " ".join(
    f"server.{i}=192.0.2.{n}:2888:3888;2181" for i, n in ZK_HOSTS.items()
)

# Source address ranges a log may hold, and nothing else.
ALLOWED_V4 = [
    ipaddress.ip_network(n)
    for n in (
        "192.0.2.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "127.0.0.0/8",
        "0.0.0.0/32",
    )
]
# Link-local addresses come from a container's random locally administered MAC and name no host.
ALLOWED_V6 = [
    ipaddress.ip_network(n) for n in ("2001:db8::/32", "::1/128", "::/128", "fe80::/10")
]
NAME = re.compile(
    r"\b(?:[a-z0-9][a-z0-9-]*\.)+(?:com|net|org|io|edu|gov|au|uk|de|ru|cn|local|internal|lan)\b"
)
JAVA_NAME = re.compile(r"^(?:java|javax|sun|jdk|org|io|com|net)\.")
EXAMPLE = ("example.com", "example.org", "example.net")
# Public names the software and the traffic's user agents print, none of them a host.
SOFTWARE_NAMES = {
    "rsyslog.com",
    "www.rsyslog.com",
    "www.google.com",
    "ahrefs.com",
    "sqlmap.org",
    "www.apache.org",
    "www.isc.org",
}
REVERSE_NAME = re.compile(
    r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.in-addr\.arpa\b"
)
# A dotted quad after `-`, `version=` or `jvm ` is a library or JVM version.
IPV4 = re.compile(
    r"(?<![\w.\-])(?<!version=)(?<!jvm )(\d{1,3}(?:\.\d{1,3}){3})(?![\w.]*\d)"
)
QUAD = r"\d{1,3}(?:\.\d{1,3}){3}"
IPV6 = re.compile(
    rf"(?<![\w:])((?:[0-9a-f]{{1,4}}:){{2,7}}(?:{QUAD}|[0-9a-f]{{1,4}})?|[0-9a-f:]*::(?:{QUAD}|[0-9a-f:])*)(?![\w:.])",
    re.IGNORECASE,
)

DOCKER = ["docker"]


def docker(
    *args: str,
    check: bool = True,
    stdin: str | None = None,
    timeout: float = 900,
    with_stderr: bool = False,
) -> str:
    """The stdout of `docker ARGS`, and its stderr too when `with_stderr` is set.

    Parsed output takes stdout alone, since a warning on stderr would read as data.
    `docker logs` and `nginx -v` write their text to stderr, so they set `with_stderr`.
    """
    done = subprocess.run(
        [*DOCKER, *args],
        input=stdin,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    if check and done.returncode != 0:
        raise SystemExit(
            f"docker {' '.join(args[:4])}: {done.stderr.strip() or done.stdout.strip()}"
        )
    return done.stdout + done.stderr if with_stderr else done.stdout


def container(
    name: str,
    image: str,
    host: str,
    last: int,
    *,
    nets: Sequence[str],
    extra: Sequence[str] = (),
    command: Sequence[str] = (),
) -> None:
    """Create a container on every network at the same last octet, then start it."""
    first, *rest = nets
    v4 = NETWORKS[first][0].rsplit(".", 1)[0]
    v6 = ["--ip6", f"2001:db8:a::{last}"] if NETWORKS[first][1] else []
    docker(
        "create",
        "--name",
        name,
        "--hostname",
        host,
        "--network",
        first,
        "--ip",
        f"{v4}.{last}",
        *v6,
        *extra,
        image,
        *command,
    )
    for net in rest:
        docker(
            "network",
            "connect",
            "--ip",
            f"{NETWORKS[net][0].rsplit('.', 1)[0]}.{last}",
            net,
            name,
        )
    docker("start", name)


def wait_for_ports(name: str, ports: Sequence[int], seconds: float = 90) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        listening = docker("exec", name, "ss", "-ltn", check=False)
        if all(re.search(rf":{p}\s", listening) for p in ports):
            return
        time.sleep(2)
    raise SystemExit(
        f"{name}: ports {list(ports)} are not all listening after {seconds:.0f}s"
    )


def zookeeper_session(commands: Sequence[str], zk_client: int) -> None:
    """One client session on the ensemble: each command on stdin, then quit."""
    docker(
        "run",
        "--rm",
        "-i",
        "--name",
        f"own-zkclient-{zk_client}",
        "--hostname",
        f"zkclient{zk_client}.example.com",
        "--network",
        "own-a",
        "--ip",
        f"192.0.2.{30 + zk_client}",
        "--entrypoint",
        "zkCli.sh",
        ZOOKEEPER,
        "-server",
        "192.0.2.5:2181,192.0.2.6:2181,192.0.2.7:2181",
        stdin="\n".join([*commands, "quit", ""]),
        check=False,
        timeout=120,
    )


def zookeeper_traffic() -> None:
    zookeeper_session(
        [
            "create /app v1",
            "create /app/config x=1",
            "get /app",
            "ls /app",
            "stat /app",
        ],
        1,
    )
    zookeeper_session(
        [
            "set /app v2",
            "get /missing",
            "create /app v3",
            "create -e /lock owner",
            "ls /",
        ],
        2,
    )
    # One node goes away and comes back, so the others hold an election and reconnect.
    docker("stop", "own-zk3")
    time.sleep(10)
    zookeeper_session(["create /during outage", "get /during"], 3)
    docker("start", "own-zk3")
    time.sleep(15)
    zookeeper_session(
        ["ls /", "get /during", "delete /app/config", "deleteall /app"], 4
    )


def server_events() -> None:
    """What the server's own users do on it: sudo, su and a script's log line."""
    docker(
        "exec", "-u", "alice", "own-server", "sudo", "-n", "/usr/bin/true", check=False
    )
    docker(
        "exec", "-u", "bob", "own-server", "sudo", "-n", "/usr/bin/true", check=False
    )
    docker(
        "exec", "own-server", "su", "-s", "/bin/sh", "-c", "true", "carol", check=False
    )
    logger = ("exec", "own-server", "logger", "-t", "backup", "-p")
    docker(*logger, "user.info", "nightly backup finished: 3 files")
    docker(*logger, "user.err", "nightly backup failed: disk quota exceeded")


def run_all(work: Path) -> None:
    """Start everything, drive it and copy each log into `work`."""
    started = time.monotonic()
    nets = list(NETWORKS)
    for name, (v4, v6) in NETWORKS.items():
        docker(
            "network",
            "create",
            "--internal",
            "--subnet",
            v4,
            *(["--ipv6", "--subnet", v6] if v6 else []),
            name,
        )
    container(
        "own-server",
        "own-logs-server",
        "mail.example.com",
        SERVER,
        nets=nets,
        extra=["--cap-add", "NET_ADMIN"],
    )
    container("own-httpd", "own-logs-httpd", "web1.example.com", HTTPD, nets=nets)
    container("own-nginx", "own-logs-nginx", "web2.example.com", NGINX, nets=nets)
    for i, last in ZK_HOSTS.items():
        container(
            f"own-zk{i}",
            ZOOKEEPER,
            f"zk{i}.example.com",
            last,
            nets=["own-a"],
            extra=["-e", f"ZOO_MY_ID={i}", "-e", f"ZOO_SERVERS={ZK_SERVERS}"],
        )
    container(
        "own-client",
        "own-logs-client",
        "client.example.org",
        10,
        nets=nets,
        extra=["--cap-add", "NET_ADMIN"],
        command=["sleep", "infinity"],
    )
    wait_for_ports("own-server", [21, 22, 25, 53, 110, 143])
    docker("exec", "own-client", "python3", "/traffic.py", "aliases")
    keygen = (
        "mkdir -p /root/.ssh && ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519"
    )
    docker("exec", "own-client", "sh", "-c", keygen)
    pub = docker("exec", "own-client", "cat", "/root/.ssh/id_ed25519.pub")
    authorise = (
        "install -d -m 700 -o alice -g alice /home/alice/.ssh"
        " && cat > /home/alice/.ssh/authorized_keys"
        " && chown alice:alice /home/alice/.ssh/authorized_keys"
        " && chmod 600 /home/alice/.ssh/authorized_keys"
    )
    docker("exec", "-i", "own-server", "sh", "-c", authorise, stdin=pub)
    docker("exec", "own-client", "python3", "/traffic.py", "server", timeout=1800)
    docker("exec", "own-client", "python3", "/traffic.py", "web", timeout=1800)
    server_events()
    zookeeper_traffic()
    docker("exec", "own-server", "postqueue", "-f", check=False)
    # Cron runs its jobs each minute, so wait until two have run.
    time.sleep(max(0.0, 150 - (time.monotonic() - started)))

    for name in ("server", "httpd", "nginx"):
        (work / name).mkdir()
    docker("cp", "own-server:/var/log/own/.", str(work / "server"))
    for remote, local in (
        ("access_log", "access.log"),
        ("access_common_log", "access-common.log"),
        ("error_log", "error.log"),
    ):
        docker(
            "cp",
            f"own-httpd:/usr/local/apache2/logs/{remote}",
            str(work / "httpd" / local),
        )
    for leaf in ("access.log", "access.json", "error.log"):
        docker("cp", f"own-nginx:/var/log/nginx/{leaf}", str(work / "nginx" / leaf))
    packages = (
        "openssh-server",
        "postfix",
        "dovecot-core",
        "bind9",
        "vsftpd",
        "rsyslog",
    )
    query = ("dpkg-query", "-W", "-f", "${Package} ${Version}\\n", *packages)
    versions = docker("exec", "own-server", *query)
    versions += docker("exec", "own-httpd", "httpd", "-v").splitlines()[0] + "\n"
    versions += docker("exec", "own-nginx", "nginx", "-v", with_stderr=True)
    log.info("software:\n%s", versions.strip())
    (work / "versions.txt").write_text(versions, encoding="utf-8")
    (work / "zookeeper").mkdir()
    for i in ZK_HOSTS:
        text = docker("logs", f"own-zk{i}", check=False, with_stderr=True)
        (work / "zookeeper" / f"zk{i}.log").write_text(text, encoding="utf-8")


def gather(work: Path) -> dict[str, bytes]:
    """Each kept log in `work`, by its `source/path` name."""
    kept: dict[str, bytes] = {}
    for kind in ("3164", "5424", "file"):
        for path in sorted((work / "server" / kind).glob("*.log")):
            kept[f"own-syslog/{kind}/{path.name}"] = path.read_bytes()
    for name in ("httpd", "nginx", "zookeeper"):
        for path in sorted((work / name).iterdir()):
            kept[f"own-{name}/{path.name}"] = path.read_bytes()
    return kept


def teardown() -> None:
    """Remove only what this script made, by name."""
    names = [
        "own-client",
        "own-server",
        "own-httpd",
        "own-nginx",
        *(f"own-zk{i}" for i in ZK_HOSTS),
    ]
    for name in names:
        docker("rm", "-f", name, check=False)
    for net in NETWORKS:
        docker("network", "rm", net, check=False)


def private_names() -> list[str]:
    """The names of this machine, its user and the docker host, which no log may hold."""
    host = docker("info", "--format", "{{.Name}}", check=False).strip()
    names = {socket.gethostname(), getpass.getuser(), host}
    return sorted({n.split(".")[0].lower() for n in names if len(n) > 3})


def fictional(kept: dict[str, bytes], private: Sequence[str]) -> list[str]:
    """Every address or name in the logs that is not from an example range."""
    problems: list[str] = []
    for key, data in sorted(kept.items()):
        text = data.decode("utf-8", "replace")
        lower = text.lower()
        problems += [f"{key}: private name {n!r}" for n in private if n in lower]
        addresses = {
            ".".join(reversed(m.groups())) for m in REVERSE_NAME.finditer(text)
        }
        addresses |= set(IPV4.findall(REVERSE_NAME.sub("", text)))
        for raw in sorted(addresses):
            try:
                ip = ipaddress.ip_address(raw)
            except ValueError:
                continue
            if not any(ip in net for net in ALLOWED_V4):
                problems.append(f"{key}: IPv4 {raw}")
        for raw in sorted(set(IPV6.findall(text))):
            try:
                ip = ipaddress.ip_address(raw)
            except ValueError:
                continue
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
                if not any(ip.ipv4_mapped in net for net in ALLOWED_V4):
                    problems.append(f"{key}: IPv4-mapped {raw}")
            elif not any(ip in net for net in ALLOWED_V6):
                problems.append(f"{key}: IPv6 {raw}")
        for raw in sorted(set(NAME.findall(text))):
            if (
                not raw.endswith(EXAMPLE)
                and raw not in SOFTWARE_NAMES
                and not JAVA_NAME.match(raw)
            ):
                problems.append(f"{key}: name {raw}")
    return problems


TAGS = {
    "3164": ("syslog",),
    "5424": ("syslog",),
    "file": ("mixed",),
    "access.log": ("access",),
    "access-common.log": ("access",),
    "access.json": ("ndjson",),
    "error.log": ("mixed",),
}
GZIP_OVER = 100 * 1024


def tags_for(key: str) -> tuple[str, ...]:
    parts = key.split("/")
    if parts[0] == "own-syslog":
        return TAGS[parts[1]]
    if parts[0] == "own-zookeeper":
        return ("mixed",)
    return TAGS[parts[1]]


def source_header(source: str, work: Path, kept: dict[str, bytes]) -> str:
    """The manifest table for a source, with how it was produced."""
    versions = (work / "versions.txt").read_text(encoding="utf-8")
    packages = "; ".join(versions.splitlines()[:6])
    zookeeper = re.search(
        rb"apache-zookeeper-(\d+\.\d+\.\d+)", kept.get("own-zookeeper/zk1.log", b"")
    )
    zk_version = zookeeper.group(1).decode() if zookeeper else "unknown"
    httpd = versions.splitlines()[6].removeprefix("Server version: ")
    nginx = versions.splitlines()[7].removeprefix("nginx version: ")
    syslog = (
        f"Debian trixie packages {packages}, in an image pinned by digest. "
        "rsyslog writes each program's lines three ways: 3164/ with a PRI, "
        "5424/ as RFC 5424, file/ in the traditional file format with no PRI"
    )
    web_httpd = (
        f"{httpd}, in an image pinned by digest. access.log is the combined "
        "format, access-common.log the common format"
    )
    web_nginx = (
        f"{nginx}, in an image pinned by digest. access.log is the stock "
        "combined format with the forwarded-for field, access.json a JSON log_format"
    )
    zk = (
        f"ZooKeeper {zk_version}, three servers in an image pinned by digest, "
        "driven through zkCli.sh with one server stopped and started again"
    )
    how = {
        "own-syslog": (
            "sshd, postfix, dovecot, named, vsftpd, cron, sudo and su syslog",
            syslog,
        ),
        "own-httpd": ("Apache httpd access and error logs", web_httpd),
        "own-nginx": ("nginx access and error logs", web_nginx),
        "own-zookeeper": ("Apache ZooKeeper server console logs", zk),
    }
    name, detail = how[source]
    return (
        f'[[source]]\nid = "{source}"\nname = "{name}, run by us"\n'
        'url = "https://github.com/hyperi-io/grippo-rs"\nref = "scripts/own_logs.py"\n'
        'licence = "Apache-2.0"\nlicence_read = "LICENSE"\nnotice = "grippo own logs"\n'
        'notice_pending = true\nmode = "committed"\nfetch = "own"\n'
        f'changes = "Real output of {detail}. scripts/own_logs.py runs it from '
        "RFC 5737 and RFC 3849 addresses and example.com names, and writes the "
        'logs unchanged."\n'
    )


def write(kept: dict[str, bytes], out: Path, rows: Path, work: Path) -> None:
    """Write each kept file under `out`, gzipped past 100 KB, and a manifest row for it."""
    by_source: dict[str, list[str]] = {}
    for key, data in sorted(kept.items()):
        source, _, path = key.partition("/")
        packed = len(data) > GZIP_OVER
        dest = out / source / (path + (".gz" if packed else ""))
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(
            gzip.compress(data, compresslevel=9, mtime=0) if packed else data
        )
        tags = ", ".join(f'"{t}"' for t in tags_for(key))
        by_source.setdefault(source, []).append(
            f'[[source.file]]\npath = "{path}"\nsha256 = "{hashlib.sha256(data).hexdigest()}"\n'
            f'tags = [{tags}]\nunit = "line"\nkeep = "all"\n'
            + ("gzip = true\n" if packed else "")
        )
        log.info(
            "%s: %d bytes, %d lines%s",
            key,
            len(data),
            data.count(b"\n"),
            ", gzipped" if packed else "",
        )
    rows.write_text(
        "\n".join(
            source_header(source, work, kept) + "\n" + "\n".join(files)
            for source, files in by_source.items()
        ),
        encoding="utf-8",
    )


def build() -> None:
    for tag, dockerfile in IMAGES.items():
        docker(
            "build", "-t", tag, "-f", str(HERE / dockerfile), str(HERE), timeout=1800
        )


def main(argv: Sequence[str]) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(encoding="utf-8", errors="replace")
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "--out", type=Path, default=CORPUS, help="where the sources are written"
    )
    ap.add_argument(
        "--rows", type=Path, required=True, help="where the manifest rows are written"
    )
    ap.add_argument(
        "--no-write", action="store_true", help="run and check, write nothing"
    )
    ap.add_argument(
        "--work", type=Path, required=True, help="where the raw logs are kept"
    )
    ap.add_argument(
        "--reuse",
        action="store_true",
        help="check and write the logs already in --work",
    )
    ap.add_argument(
        "--docker", default="docker", help="the docker command, split on spaces"
    )
    args = ap.parse_args(argv[1:])
    DOCKER[:] = shlex.split(args.docker)

    if not args.reuse:
        args.work.mkdir(parents=True, exist_ok=True)
        if any(args.work.iterdir()):
            raise SystemExit(f"{args.work} is not empty")
        build()
        try:
            run_all(args.work)
        finally:
            teardown()
            for tag in IMAGES:
                docker("rmi", tag, check=False)
    kept = gather(args.work)
    empty = [k for k, v in kept.items() if not v.strip()]
    if empty:
        log.error("empty: %s", empty)
    problems = fictional(kept, private_names())
    if problems:
        log.error("not fictional:\n%s", "\n".join(problems))
        return 1
    if not args.no_write:
        write(kept, args.out, args.rows, args.work)
    return 1 if empty else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
