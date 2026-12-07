import datetime as dt
import fnmatch
import glob
import os
import socket
import ssl
import subprocess

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


def parse_openssl_date(text):
    month, day, clock, year = text.split()[:4]
    hour, minute, second = (int(x) for x in clock.split(":"))
    return dt.datetime(int(year), MONTHS[month], int(day), hour, minute, second,
                       tzinfo=dt.timezone.utc)


def cert_info(pem):
    proc = subprocess.run(["openssl", "x509", "-noout", "-enddate", "-subject"],
                          input=pem, capture_output=True)
    if proc.returncode != 0:
        raise ValueError(proc.stderr.decode(errors="replace").strip() or "unreadable certificate")
    not_after = subject = None
    for line in proc.stdout.decode(errors="replace").splitlines():
        if line.startswith("notAfter="):
            not_after = parse_openssl_date(line[len("notAfter="):])
        elif line.startswith("subject="):
            subject = line[len("subject="):].strip()
    if not_after is None:
        raise ValueError("no expiry date found")
    return not_after, subject


def parse_host(spec):
    """Parse name[@address][:port] into (sni, address, port)."""
    name, _, addr = spec.partition("@")
    target = addr or name
    port = 443
    if target.startswith("["):
        host, _, rest = target[1:].partition("]")
        if rest.startswith(":"):
            port = int(rest[1:])
    elif target.count(":") == 1:
        host, p = target.split(":")
        port = int(p)
    else:
        host = target
    return (name if addr else host), host, port


def fetch_served_cert(sni, host, port, timeout):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=sni) as tls:
            der = tls.getpeercert(binary_form=True)
    return ssl.DER_cert_to_PEM_cert(der).encode("ascii")


def _ignored(name, patterns):
    return any(fnmatch.fnmatch(name, p) for p in patterns)


def collect(cfg):
    certs, errors = [], []

    for pattern in cfg.cert_globs:
        for path in sorted(glob.glob(pattern)):
            base = os.path.basename(path)
            name = os.path.basename(os.path.dirname(path)) if base in ("cert.pem", "fullchain.pem") else base
            if _ignored(name, cfg.ignore):
                continue
            item = {"key": "file:" + path, "name": name, "source": "file", "path": path}
            try:
                with open(path, "rb") as f:
                    item["not_after"], item["subject"] = cert_info(f.read())
                certs.append(item)
            except (OSError, ValueError) as exc:
                item["error"] = str(exc)
                errors.append(item)

    for spec in cfg.served_hosts:
        item = {"key": "host:" + spec, "name": spec, "source": "host", "address": spec}
        try:
            sni, host, port = parse_host(spec)
        except ValueError:
            item["error"] = "invalid format, expected name[@address][:port]"
            errors.append(item)
            continue
        if _ignored(sni, cfg.ignore):
            continue
        item.update(name=sni, address=f"{host}:{port}")
        try:
            item["not_after"], item["subject"] = cert_info(fetch_served_cert(sni, host, port, cfg.timeout))
            certs.append(item)
        except (OSError, ValueError, ssl.SSLError) as exc:
            item["error"] = str(exc) or exc.__class__.__name__
            errors.append(item)

    return certs, errors
