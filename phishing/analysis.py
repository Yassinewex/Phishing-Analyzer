"""From an email to a verdict."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from . import checks
from .domains import SETTINGS
from .message import Email, parse

LABELS = {"phishing": "Phishing", "suspicious": "Suspicious", "clear": "No sign of phishing"}
ADVICE = {
    "phishing": "Do not click, do not answer. Report the email and delete it. If someone already clicked, change their password and look for the "
                "addresses below in the logs.",
    "suspicious": "Do not click. Check with the sender by another way, for example the phone number you already have.",
    "clear": "Nothing here looks like phishing. A program can be wrong: if the request is unusual, ask the sender by another way.",
}


@dataclass
class Analysis:
    mail: Email
    auth: checks.Authentication
    findings: list[checks.Finding]

    @property
    def score(self) -> int:
        return min(100, sum(f.points for f in self.findings))

    @property
    def verdict(self) -> str:
        return "phishing" if self.score >= SETTINGS["phishing"] else "suspicious" if self.score >= SETTINGS["suspicious"] else "clear"

    @property
    def label(self) -> str:
        return LABELS[self.verdict]

    @property
    def advice(self) -> str:
        return ADVICE[self.verdict]

    @property
    def case(self) -> str:
        """Short number of the email, always the same for the same file."""
        return hashlib.sha256(self.mail.raw).hexdigest()[:8]

    @property
    def techniques(self) -> list[str]:
        return sorted({f.technique for f in self.findings if f.technique and f.points})


def analyse(raw: bytes) -> Analysis:
    mail = parse(raw)
    auth = checks.authentication(mail)
    found = checks.sender(mail, auth) + checks.links(mail, auth) + checks.content(mail, auth) + checks.attachments(mail)
    return Analysis(mail, auth, sorted(found, key=lambda f: -f.points))
