#!/usr/bin/python3
"""Check the local HTTPS pairing and enable the Wazuh 4.x custom integration."""

import grp
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from tempfile import NamedTemporaryFile

FOLDER = Path(__file__).resolve().parent
MANAGER = Path("/var/ossec")
INTEGRATION = "custom-trace-soc"
CONFIG = MANAGER / "etc/ossec.conf"
INSTALLED = MANAGER / "etc/trace-soc-receiver"
BEGIN = b"<!-- TRACE-SOC live forwarding: begin -->"
END = b"<!-- TRACE-SOC live forwarding: end -->"
BLOCK = b"\n".join((
    b"  " + BEGIN,
    b"  <integration>",
    b"    <name>custom-trace-soc</name>",
    b"    <rule_id>100110</rule_id>",
    b"    <alert_format>json</alert_format>",
    b"  </integration>",
    b"  " + END,
)) + b"\n"

def snapshot(path):
    if not path.exists():
        return None
    attrs = path.stat()
    return path.read_bytes(), stat.S_IMODE(attrs.st_mode), attrs.st_uid, attrs.st_gid

def atomic_write(path, data, mode, uid, gid):
    with NamedTemporaryFile(dir=path.parent, prefix=".trace-", delete=False) as temp:
        target = Path(temp.name)
        try:
            os.fchmod(temp.fileno(), mode)
            os.fchown(temp.fileno(), uid, gid)
            temp.write(data)
            temp.flush()
            os.fsync(temp.fileno())
            target.replace(path)
        finally:
            target.unlink(missing_ok=True)

def add_block(source):
    if BEGIN in source or END in source:
        if source.count(BEGIN) == source.count(END) == 1 and BLOCK.strip() in source:
            return source
        raise RuntimeError("The existing TRACE integration block needs review before enabling.")
    if re.search(rb"<name>\s*custom-trace-soc\s*</name>", source):
        raise RuntimeError("A custom-trace-soc integration already exists.")
    for tag in re.finditer(rb"<!--[\s\S]*?-->|</ossec_config\s*>", source):
        if tag[0].startswith(b"</"):
            return source[:tag.start()] + b"\n" + BLOCK + source[tag.start():]
    raise RuntimeError("Could not find a closing ossec_config tag.")

def check(via_asus=False):
    cmd = [sys.executable, str(FOLDER / INTEGRATION), "--check", str(FOLDER)]
    if via_asus:
        cmd.append("--via-asus")
    subprocess.run(cmd, check=True)

def enable(via_asus=False):
    if os.geteuid() != 0 or not CONFIG.is_file():
        raise RuntimeError("Run enable with sudo inside soc01.")
    check(via_asus)
    config_before = snapshot(CONFIG)
    candidate = add_block(config_before[0])
    group = grp.getgrnam("wazuh").gr_gid
    receiver = json.loads((FOLDER / "receiver.json").read_text())
    receiver["via_asus"] = via_asus
    targets = [
        (MANAGER / "integrations" / INTEGRATION, (FOLDER / INTEGRATION).read_bytes(), 0o750),
        (INSTALLED / "receiver.json", (json.dumps(receiver, indent=2) + "\n").encode(), 0o640),
        (INSTALLED / "receiver.pem", (FOLDER / "receiver.pem").read_bytes(), 0o640),
    ]
    backups = {path: snapshot(path) for path, _, _ in targets}
    backup = CONFIG.with_name("ossec.conf.before-trace-" + datetime.now().strftime("%Y%m%d-%H%M%S-%f"))
    shutil.copy2(CONFIG, backup)
    print(f"Config backup: {backup}", flush=True)
    INSTALLED.mkdir(mode=0o750, exist_ok=True)
    os.chown(INSTALLED, 0, group)
    os.chmod(INSTALLED, 0o750)
    restart_attempted = False
    try:
        for path, content, mode in targets:
            atomic_write(path, content, mode, 0, group)
        if candidate != config_before[0]:
            atomic_write(CONFIG, candidate, *config_before[1:])
        subprocess.run([str(MANAGER / "bin/wazuh-integratord"), "-t"], check=True)
        restart_attempted = True
        subprocess.run(["systemctl", "restart", "wazuh-manager"], check=True)
        subprocess.run(["systemctl", "is-active", "wazuh-manager"], check=True)
    except (OSError, subprocess.CalledProcessError, KeyboardInterrupt):
        atomic_write(CONFIG, *config_before)
        for path, old in backups.items():
            if old is None:
                path.unlink(missing_ok=True)
            else:
                atomic_write(path, *old)
        if restart_attempted:
            subprocess.run(["systemctl", "restart", "wazuh-manager"], check=False)
        raise
    print("Enabled. New Wazuh alerts for rule 100110 will be forwarded automatically.")

if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["enable"]:
            enable()
        elif sys.argv[1:] == ["enable-via-asus"]:
            enable(via_asus=True)
        elif sys.argv[1:] == ["check"]:
            check()
        else:
            raise ValueError("Usage: python3 install-on-soc01.py check | enable | enable-via-asus")
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        print(error, file=sys.stderr)
        sys.exit(1)
