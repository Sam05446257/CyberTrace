import os


_secret_key = os.environ.get("CYBERTRACE_SECRET_KEY", "")
if len(_secret_key) < 32:
    raise RuntimeError(
        "Production startup requires CYBERTRACE_SECRET_KEY to contain at least 32 characters."
    )

from app import app  # noqa: E402
