"""Per-seed synthetic Linux host identity and static shell simulator."""
from __future__ import annotations

import random
import shlex
import time
from datetime import datetime, timedelta, timezone
from typing import Callable

HARDWARE_PROFILES = [
    (
        "Dell Inc.",
        "PowerEdge R340",
        ["F8:BC:12", "14:18:77"],
        "Intel(R) Xeon(R) E-2234 CPU @ 3.60GHz",
        4,
        [16, 32],
    ),
    (
        "HPE",
        "ProLiant DL360 Gen10",
        ["94:57:A5", "3C:D9:2B"],
        "Intel(R) Xeon(R) Silver 4210R CPU @ 2.40GHz",
        10,
        [32, 64],
    ),
    (
        "Supermicro",
        "SYS-5019P-MR",
        ["AC:1F:6B"],
        "Intel(R) Xeon(R) Gold 5218 CPU @ 2.30GHz",
        16,
        [64, 128],
    ),
]

OS_PROFILES = [
    {
        "pretty": "Ubuntu 22.04.4 LTS",
        "id": "ubuntu",
        "ver": "22.04",
        "kfmt": "5.15.0-{}-generic",
        "kn": (91, 119),
        "nginx": "nginx/1.18.0 (Ubuntu)",
    },
    {
        "pretty": "Debian GNU/Linux 12 (bookworm)",
        "id": "debian",
        "ver": "12",
        "kfmt": "6.1.0-{}-amd64",
        "kn": (13, 25),
        "nginx": "nginx/1.22.1",
    },
]

HOST_ROLES = ["app-prod", "db-fin", "web-int", "files", "jump", "build", "erp"]
USER_NAMES = ["jmorgan", "slee", "rpatel", "akovacs", "tnguyen", "dchen", "mrossi", "lfischer"]

AUTH_MESSAGES = [
    "CRON: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)",
    "CRON: pam_unix(cron:session): session closed for user root",
    "sshd: Accepted publickey for {u} from {ip} port {p} ssh2: ED25519 SHA256:{h}",
    "sshd: Disconnected from user {u} {ip} port {p}",
    "sudo: {u} : TTY=pts/0 ; PWD=/home/{u} ; USER=root ; COMMAND=/usr/bin/systemctl status nginx",
]

SYSLOG_MESSAGES = [
    "systemd[1]: Starting Daily apt download activities...",
    "systemd[1]: Finished Daily apt download activities.",
    "CRON: (root) CMD (/usr/local/bin/backup.sh >/dev/null 2>&1)",
    "systemd[1]: Starting Rotate log files...",
    "systemd[1]: logrotate.service: Deactivated successfully.",
    'rsyslogd: [origin software="rsyslogd"] rsyslogd was HUPed',
]

CPU_FLAGS = (
    "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 "
    "clflush mmx fxsr sse sse2 ss ht syscall nx rdtscp lm constant_tsc pni "
    "pclmulqdq ssse3 fma cx16 sse4_1 sse4_2 movbe popcnt aes xsave avx f16c rdrand"
)


def _syslog_stamp(dt: datetime) -> str:
    return f"{dt.strftime('%b')} {dt.day:2d} {dt.strftime('%H:%M:%S')}"


class Profile:
    """Synthetic bare-metal Linux machine identity keyed by a rebuild seed."""

    def __init__(self, seed: str) -> None:
        self.seed = str(seed)
        rng = random.Random(self.seed)
        vendor, model, ouis, cpu, cores, rams = rng.choice(HARDWARE_PROFILES)
        self.vendor = vendor
        self.model = model
        self.cpu = cpu
        self.cores = cores
        self.ram_gb = rng.choice(rams)
        self.mac = ":".join(
            [rng.choice(ouis)] + [f"{rng.randint(0, 255):02x}" for _ in range(3)]
        ).lower()
        self.os = rng.choice(OS_PROFILES)
        self.kn = rng.randint(*self.os["kn"])
        self.hostname = f"{rng.choice(HOST_ROLES)}-{rng.randint(1, 9):02d}"
        self.users = rng.sample(USER_NAMES, 4)
        self.boot = time.time() - rng.randint(9, 140) * 86400 - rng.randint(0, 86399)
        self.serial = "".join(
            rng.choice("ABCDEFGHJKLMNPQRSTUVWXYZ0123456789") for _ in range(7)
        )
        self.ip = f"10.{rng.randint(10, 40)}.{rng.randint(0, 250)}.{rng.randint(5, 250)}"
        self.kernel = self.os["kfmt"].format(self.kn)
        self.server_banner = self.os["nginx"]

    def uname(self) -> str:
        """Return a synthetic `uname -a` string."""
        distro = self.os["id"].capitalize()
        return f"Linux {self.hostname} {self.kernel} #{self.kn + 1}-{distro} SMP x86_64 GNU/Linux"

    def uptime_s(self) -> float:
        """Return simulated uptime in seconds."""
        return time.time() - self.boot

    def uptime(self) -> str:
        """Return a synthetic `uptime` output line."""
        seconds = int(self.uptime_s())
        days = seconds // 86400
        hours = (seconds % 86400) // 3600
        minutes = (seconds % 3600) // 60
        load_rng = random.Random(f"{self.seed}{int(time.time() // 60)}")
        return (
            f" {datetime.now().strftime('%H:%M:%S')} up {days} days, {hours}:{minutes:02d},  "
            f"2 users,  load average: {load_rng.uniform(0.05, 0.6):.2f}, "
            f"{load_rng.uniform(0.05, 0.5):.2f}, {load_rng.uniform(0.05, 0.4):.2f}"
        )

    def os_release(self) -> str:
        """Return synthetic `/etc/os-release` contents."""
        return (
            f'PRETTY_NAME="{self.os["pretty"]}"\n'
            f'NAME="{self.os["id"].capitalize()}"\n'
            f'VERSION_ID="{self.os["ver"]}"\n'
            f'ID={self.os["id"]}'
        )

    def cpuinfo(self) -> str:
        """Return synthetic `/proc/cpuinfo` contents."""
        vendor_id = "AuthenticAMD" if "AMD" in self.cpu else "GenuineIntel"
        return "\n".join(
            f"processor\t: {idx}\n"
            f"vendor_id\t: {vendor_id}\n"
            f"model name\t: {self.cpu}\n"
            f"cpu cores\t: {self.cores}\n"
            f"flags\t\t: {CPU_FLAGS}\n"
            for idx in range(self.cores)
        )

    def lscpu(self) -> str:
        """Return synthetic `lscpu` summary output."""
        return (
            f"Architecture:        x86_64\n"
            f"CPU(s):              {self.cores}\n"
            f"Model name:          {self.cpu}\n"
            f"Thread(s) per core:  1"
        )

    def meminfo(self) -> str:
        """Return synthetic `/proc/meminfo` contents."""
        total_kb = self.ram_gb * 1024 * 1000
        rng = random.Random(f"{self.seed}{int(time.time() // 30)}")
        used_kb = int(total_kb * rng.uniform(0.25, 0.45))
        return (
            f"MemTotal:       {total_kb} kB\n"
            f"MemFree:        {total_kb - used_kb} kB\n"
            f"MemAvailable:   {total_kb - used_kb + 800000} kB"
        )

    def free(self) -> str:
        """Return synthetic `free` memory table."""
        total_mb = self.ram_gb * 1000
        rng = random.Random(f"{self.seed}{int(time.time() // 30)}")
        used_mb = int(total_mb * rng.uniform(0.25, 0.45))
        free_mb = total_mb - used_mb - 900
        return (
            "               total        used        free      shared  buff/cache   available\n"
            f"Mem:          {total_mb:>6}      {used_mb:>6}      {free_mb:>6}         "
            f"{rng.randint(2, 40):>3}         900      {total_mb - used_mb:>6}\n"
            "Swap:          2047           0        2047"
        )

    def ip_link(self) -> str:
        """Return synthetic `ip addr` / `ifconfig` interface output."""
        broadcast = f"{self.ip.rsplit('.', 1)[0]}.255"
        return (
            "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN\n"
            "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
            "2: eno1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP\n"
            f"    link/ether {self.mac} brd ff:ff:ff:ff:ff:ff\n"
            f"    inet {self.ip}/24 brd {broadcast} scope global eno1"
        )

    def net_dev(self) -> str:
        """Return synthetic `/proc/net/dev` traffic counters."""
        seconds = self.uptime_s()
        return (
            "Inter-|   Receive\n"
            f"  eno1: {int(seconds * 4100 + 9e9)} {int(seconds * 5.2 + 7e6)}    0    0\n"
            f"    lo: {int(seconds * 90)} {int(seconds * 0.4)}    0    0"
        )

    def ss(self) -> str:
        """Return synthetic `ss` / `netstat` socket table."""
        rng = random.Random(f"{self.seed}{int(time.time() // 30)}")
        subnet = self.ip.split(".")[1]
        peers = [
            f"10.{subnet}.{rng.randint(0, 250)}.{rng.randint(5, 250)}"
            for _ in range(4)
        ]
        rows = [
            f"ESTAB  0  0  {self.ip}:{local_port}  {peer}:{rng.randint(30000, 60000)}"
            for peer, local_port in zip(peers, (22, 443, 5432, 443))
        ]
        header = (
            "State  Recv-Q Send-Q Local Address:Port  Peer Address:Port\n"
            "LISTEN 0  128  0.0.0.0:22  0.0.0.0:*\n"
            "LISTEN 0  511  0.0.0.0:80  0.0.0.0:*\n"
        )
        return header + "\n".join(rows)

    def dmi(self) -> str:
        """Return synthetic `dmidecode` hardware information."""
        return (
            "System Information\n"
            f"\tManufacturer: {self.vendor}\n"
            f"\tProduct Name: {self.model}\n"
            f"\tSerial Number: {self.serial}"
        )

    def crontab(self) -> str:
        """Return synthetic `/etc/crontab` entries."""
        return (
            "17 * * * * root cd / && run-parts --report /etc/cron.hourly\n"
            "25 2 * * * root /usr/local/bin/backup.sh >/dev/null 2>&1\n"
            "0 4 * * 0 root /usr/sbin/logrotate /etc/logrotate.conf"
        )

    def passwd(self) -> str:
        """Return synthetic `/etc/passwd` entries."""
        base = (
            "root:x:0:0:root:/root:/bin/bash\n"
            "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
            "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
            "sshd:x:109:65534::/run/sshd:/usr/sbin/nologin"
        )
        users_block = "".join(
            f"\n{username}:x:{1000 + idx}:{1000 + idx}::/home/{username}:/bin/bash"
            for idx, username in enumerate(self.users)
        )
        return base + users_block

    def _format_log_entry(
        self,
        kind: str,
        stamp_dt: datetime,
        rng: random.Random,
        subnet: str,
    ) -> str:
        if kind == "auth":
            key_hash = "".join(
                rng.choice("abcdefghijklmnopqrstuvwxyzABCDEF0123456789") for _ in range(43)
            )
            msg = rng.choice(AUTH_MESSAGES).format(
                u=rng.choice(self.users),
                ip=f"10.{subnet}.{rng.randint(0, 250)}.{rng.randint(5, 250)}",
                p=rng.randint(30000, 60000),
                h=key_hash,
            )
        else:
            msg = rng.choice(SYSLOG_MESSAGES)

        proc, _, rest = msg.partition(": ")
        proc_name = proc.split("[")[0]
        pid = rng.randint(800, 31999)
        return f"{_syslog_stamp(stamp_dt)} {self.hostname} {proc_name}[{pid}]: {rest or msg}"

    def log(self, kind: str, lines: int = 40) -> str:
        """Generate deterministic background auth or system log lines."""
        entries: list[tuple[datetime, str]] = []
        current_dt = datetime.now()
        subnet = self.ip.split(".")[1]
        for mins_ago in range(90, -1, -1):
            bucket_dt = current_dt - timedelta(minutes=mins_ago)
            rng = random.Random(f"{self.seed}{kind}{bucket_dt:%Y%m%d%H%M}")
            for _ in range(rng.choice([0, 1, 1, 2, 3])):
                stamp_dt = bucket_dt.replace(second=rng.randint(0, 59), microsecond=0)
                line = self._format_log_entry(kind, stamp_dt, rng, subnet)
                entries.append((stamp_dt, line))
        entries.sort(key=lambda pair: pair[0])
        return "\n".join(line for _, line in entries[-lines:])

    def _virtual_files(self) -> dict[str, Callable[[], str]]:
        return {
            "/etc/passwd": self.passwd,
            "/etc/os-release": self.os_release,
            "/etc/hostname": lambda: self.hostname,
            "/proc/cpuinfo": self.cpuinfo,
            "/proc/meminfo": self.meminfo,
            "/proc/version": self.uname,
            "/proc/net/dev": self.net_dev,
            "/proc/uptime": self._proc_uptime,
            "/proc/1/cgroup": lambda: "0::/init.scope",
            "/var/log/auth.log": lambda: self.log("auth"),
            "/var/log/syslog": lambda: self.log("sys"),
            "/etc/crontab": self.crontab,
            "/sys/class/dmi/id/sys_vendor": lambda: self.vendor,
            "/sys/class/dmi/id/product_name": lambda: self.model,
        }

    def _handle_cat(self, args: list[str]) -> str:
        target = args[0]
        if target == "/etc/shadow":
            return "cat: /etc/shadow: Permission denied"
        files = self._virtual_files()
        if target in files:
            return files[target]()
        return f"cat: {target[:60]}: No such file or directory"

    def _handle_ls(self, args: list[str]) -> str | None:
        target = next((arg for arg in args if not arg.startswith("-")), ".")
        if target == "/home":
            return "  ".join(self.users)
        if target == "/var/log":
            return "auth.log  syslog  nginx  apt  dpkg.log"
        if target.startswith("/.dockerenv"):
            return f"ls: cannot access '{target}': No such file or directory"
        if target in (".", f"/home/{self.users[0]}", "~"):
            return "backup.tar.gz  notes.txt  scripts"
        return None

    def _simple_commands(self, sudo: bool) -> dict[str, Callable[[], str]]:
        user = self.users[0]
        return {
            "whoami": lambda: "root" if sudo else user,
            "id": lambda: f"uid=1000({user}) gid=1000({user}) groups=1000({user}),27(sudo)",
            "hostname": lambda: self.hostname,
            "pwd": lambda: f"/home/{user}",
            "uptime": self.uptime,
            "lscpu": self.lscpu,
            "free": self.free,
            "nproc": lambda: str(self.cores),
            "systemd-detect-virt": lambda: "none",
            "crontab": self.crontab,
            "ss": self.ss,
            "netstat": self.ss,
            "w": self.uptime,
            "ip": self.ip_link,
            "ifconfig": self.ip_link,
            "date": lambda: datetime.now(timezone.utc).strftime("%a %b %e %H:%M:%S UTC %Y"),
            "ps": lambda: (
                "USER   PID %CPU %MEM COMMAND\n"
                "root     1  0.0  0.1 /sbin/init\n"
                "root   612  0.0  0.2 /usr/sbin/sshd -D\n"
                "www-data 940 0.0  0.3 nginx: worker process\n"
                f"{user} 2214  0.0  0.1 -bash"
            ),
        }

    def _proc_uptime(self) -> str:
        secs = self.uptime_s()
        return f"{secs:.2f} {secs * self.cores * 0.97:.2f}"

    def _handle_uname(self, args: list[str]) -> str:
        flag = args[0] if args else ""
        uname_map = {"-r": self.kernel, "-s": "Linux", "-m": "x86_64", "-n": self.hostname}
        return uname_map.get(flag, self.uname() if args else "Linux")

    def _dispatch_command(self, command: str, args: list[str], sudo: bool) -> str | None:
        if command == "cat" and args:
            return self._handle_cat(args)
        if command == "ls":
            return self._handle_ls(args)
        if command == "uname":
            return self._handle_uname(args)
        if command == "dmidecode":
            denied = "/sys/firmware/dmi/tables/smbios_entry_point: Permission denied"
            return self.dmi() if sudo else denied
        if command in ("cd", "clear", "exit", "export"):
            return ""
        handler = self._simple_commands(sudo).get(command)
        return handler() if handler else None

    def execute(self, cmd: str) -> str | None:
        """Simulate common Linux commands; return None to fall through to adaptive LLM."""
        try:
            argv = shlex.split(cmd)
        except ValueError:
            return "bash: syntax error: unexpected end of file"
        if not argv:
            return ""
        sudo = argv[0] == "sudo"
        if sudo:
            argv = argv[1:] or ["sudo"]
        return self._dispatch_command(argv[0], argv[1:], sudo)
