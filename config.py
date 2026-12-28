import os
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
DATABASE_PATH = Path(os.environ.get("CYBERTRACE_DATABASE", BASE_DIR / "cybertrace.db"))
SECRET_KEY = os.environ.get("CYBERTRACE_SECRET_KEY") or os.urandom(32).hex()
REQUEST_TIMEOUT = 5
MAX_SUBDOMAINS = 100
APP_NAME = "CyberTrace"
