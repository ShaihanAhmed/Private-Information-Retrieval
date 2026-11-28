"""All runtime configuration comes from environment variables (12-factor)."""
import os, secrets, tempfile
from urllib.parse import urlparse

ROLE = os.environ.get("ROLE", "ALL").upper()            # ALL | A | B  (which PIR servers this process hosts)
SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)   # MUST be identical on A and B deployments
SECRET_KEY_IS_RANDOM = not os.environ.get("SECRET_KEY")
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN")             # if set, key rotation requires X-Admin header
KEY_PASSPHRASE = os.environ.get("KEY_PASSPHRASE") or SECRET_KEY   # encrypts private keys at rest
DEMO_MODE = os.environ.get("DEMO_MODE", "1") == "1"     # exposes /logs + malicious-server toggle for teaching
PUBLIC_URLS = {s: os.environ.get(f"PUBLIC_{s}_URL", "").rstrip("/") for s in "AB"}  # "" = same origin
SESSION_TTL = 3600


def _data_dir():
    d = os.environ.get("DATA_DIR", "data")
    try:
        os.makedirs(d, exist_ok=True)
        probe = os.path.join(d, ".w"); open(probe, "w").close(); os.remove(probe)
        return d
    except OSError:                                      # read-only FS on some hosts
        return tempfile.gettempdir()


DATA_DIR = _data_dir()


def allowed_origins():
    o = {x.strip() for x in os.environ.get("ALLOWED_ORIGINS", "").split(",") if x.strip()}
    for u in PUBLIC_URLS.values():
        if u:
            p = urlparse(u); o.add(f"{p.scheme}://{p.netloc}")
    return o
