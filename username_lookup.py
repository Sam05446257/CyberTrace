from modules.domain_lookup import InvestigationError


def review_username(value: str) -> dict[str, str]:
    username = value.strip()
    if not 1 <= len(username) <= 64 or any(ord(char) < 32 for char in username):
        raise InvestigationError("Enter a username between 1 and 64 printable characters.")
    return {
        "username": username,
        "status": "manual_review",
        "summary": (
            "No external profile services were queried. Use only accounts you own or are authorized "
            "to review; verify any public profile manually and record its URL in your case notes."
        ),
    }
