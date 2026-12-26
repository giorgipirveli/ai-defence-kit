"""The systems for the tests with real services: Debian 13 (default), Ubuntu 24.04, Rocky Linux 9 (Red Hat family). Official images and packages of each system only, on Rocky with EPEL for fail2ban.
Used by "--system NAME" of the tests. "python3 tests/systems.py [NAME ...]" builds the images and prints the versions."""
import subprocess, sys
END = '\nRUN rm -f /etc/fail2ban/jail.d/* /usr/sbin/policy-rc.d\nSTOPSIGNAL SIGRTMIN+3\nCMD ["/sbin/init"]\n'
APT = "\nRUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends systemd systemd-sysv dbus libpam-systemd nginx fail2ban nftables iproute2 python3 python3-systemd openssh-server openssh-client sudo cron rsyslog logrotate procps curl openssl ca-certificates >/dev/null && apt-get clean" + END
DNF = "\nRUN dnf install -y -q epel-release >/dev/null && dnf install -y -q --allowerasing --setopt=install_weak_deps=False coreutils systemd dbus-broker nginx fail2ban-server nftables iproute python3 python3-systemd openssh-server openssh-clients sudo cronie rsyslog logrotate procps-ng curl-minimal openssl util-linux hostname findutils diffutils passwd >/dev/null && dnf clean all >/dev/null\nRUN chmod 400 /etc/shadow" + END  # 400: on a test computer with Ubuntu, its AppArmor also watches unix_chkpwd in containers, and that must not read a file with the mode 000
SYSTEMS = {  # name: official image, packages, unit of sshd, account of nginx, file that "systemctl reload nftables" reads, unit of cron
    "debian": ("debian:trixie-slim", APT, "ssh", "www-data", "/etc/nftables.conf", "cron"),
    "ubuntu": ("ubuntu:24.04", APT, "ssh", "www-data", "/etc/nftables.conf", "cron"),
    "rocky": ("rockylinux:9", DNF, "sshd", "nginx", "/etc/sysconfig/nftables.conf", "crond")}
SSHD, WEB, NFT, CRON = ({k: v[n] for k, v in SYSTEMS.items()} for n in (2, 3, 4, 5))
def image(name):
    """The image of this system. Builds it if it is not there."""
    tag = f"aisoc-system-{name}:1"
    if not subprocess.run(["docker", "images", "-q", tag], capture_output=True, text=True).stdout.strip():
        r = subprocess.run(["docker", "build", "-t", tag, "-"], input=f"FROM {SYSTEMS[name][0]}{SYSTEMS[name][1]}", capture_output=True, text=True, timeout=900)
        if r.returncode: sys.exit(f"BROKEN RUN: the image for {name} was not built: {r.stderr[-900:]}")
    return tag
if __name__ == "__main__":
    for n in sys.argv[1:] or SYSTEMS:
        r = subprocess.run(["docker", "run", "--rm", "--network", "none", image(n), "sh", "-c", '. /etc/os-release; echo "$PRETTY_NAME"; systemctl --version | head -1; python3 -V; nft --version; fail2ban-server --version; nginx -v; ssh -V'], capture_output=True, text=True); print(f"{n}: " + " | ".join((r.stdout + r.stderr).splitlines()))
