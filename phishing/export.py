"""Give the result to other tools: Sigma rules for Detection-Lab, a list of indicators, an alert for the SOC."""
from __future__ import annotations

import csv
import io
import json
import re
import urllib.error
import urllib.request
import uuid
from datetime import UTC, datetime

import yaml

from .analysis import Analysis
from .checks import defang, suspicious_links

NAMESPACE = uuid.UUID("7b0f4d1c-0c1e-5a55-9c1e-6d1f0b7f3a10")
SEVERITY = {"phishing": "elevee", "suspicious": "moyenne", "clear": "faible"}


def indicators(a: Analysis) -> list[dict]:
    """What to look for in the logs."""
    out = []

    def add(kind, value, note):
        if value and not any(i["value"] == value for i in out):
            out.append({"type": kind, "value": value, "note": note})

    if a.verdict != "clear":
        for link in suspicious_links(a.mail, a.findings):
            add("domain", link.host, f"link in the email ({link.where})")
            add("url", link.url, f"link in the email ({link.where})")
        for f in a.mail.attachments:
            add("sha256", f.sha256, f"attachment {f.name}")
            add("filename", f.name, "attachment")
        add("email", a.mail.sender, "sender")
        if a.mail.reply_to != a.mail.sender:
            add("email", a.mail.reply_to, "answer address")
    return out


def to_csv(a: Analysis) -> str:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["type", "value", "note"])
    for i in indicators(a):
        # A value that starts like a formula would run in a spreadsheet
        writer.writerow([("'" + v if v[:1] in "=+-@\t" else v) for v in i.values()])
    return out.getvalue()


def to_json(a: Analysis) -> str:
    return json.dumps({
        "case": a.case, "verdict": a.verdict, "score": a.score, "subject": a.mail.subject, "from": a.mail.sender,
        "from_name": a.mail.sender_name, "reply_to": a.mail.reply_to, "to": a.mail.to, "date": a.mail.date,
        "authentication": {"spf": a.auth.spf, "dkim": a.auth.dkim, "dmarc": a.auth.dmarc, "checked_by": a.auth.checked_by},
        "techniques": a.techniques,
        "findings": [{"code": f.code, "title": f.title, "why": f.why, "points": f.points, "technique": f.technique, "evidence": f.evidence}
                     for f in a.findings],
        "indicators": indicators(a)}, ensure_ascii=False, indent=2) + "\n"


def _rule(a: Analysis, part: str, title: str, description: str, technique: str, category: str, detection: dict, response: str) -> dict:
    return {
        "title": title, "id": str(uuid.uuid5(NAMESPACE, a.case + part)), "name": f"phishing_{a.case}_{part}", "status": "experimental",
        "description": description, "author": "Phishing-Analyzer", "date": datetime.now(UTC).strftime("%Y-%m-%d"),
        "tags": ["attack.initial-access", f"attack.{technique.lower()}"],
        "logsource": {"product": "windows", "category": category}, "detection": detection | {"condition": "selection"},
        "falsepositives": ["An analyst who studies the email"], "level": "high", "response": response,
    }


def to_sigma(a: Analysis) -> str:
    """Rules that find the people who clicked or opened the file. Empty if there is nothing to look for."""
    subject = re.sub(r"\s+", " ", a.mail.subject)[:80] or "no subject"
    rules, found = [], indicators(a)
    hosts = sorted({i["value"] for i in found if i["type"] == "domain" and not re.fullmatch(r"[\d.:]+", i["value"])})
    names = sorted({i["value"] for i in found if i["type"] == "filename" and len(i["value"]) > 6})
    if hosts:
        rules.append(_rule(a, "link", f"Phishing link opened (email {a.case})", f"A computer looked for a site named in the phishing email “{subject}”.",
                           "T1566.002", "dns_query", {"selection": {"QueryName": hosts}},
                           "Ask the user what they typed on the page. Change their password and close their sessions."))
    if names:
        rules.append(_rule(a, "file", f"Phishing attachment saved (email {a.case})", f"A file with the name of an attachment of the phishing email “{subject}” "
                           "was saved.", "T1566.001", "file_event", {"selection": {"TargetFilename|endswith": [f"\\{n}" for n in names]}},
                           "Isolate the computer if the file was opened, then delete the file."))
    return "---\n".join(yaml.safe_dump(r, sort_keys=False, allow_unicode=True, width=160) for r in rules)


def to_soc(a: Analysis) -> dict:
    """Alert in the format of the SOC platform."""
    reasons = "; ".join(f.title for f in a.findings[:5]) or "no reason"
    proof = ", ".join(defang(i["value"]) for i in indicators(a) if i["type"] in ("domain", "filename"))[:600]
    alert = {
        "description": f"Email {a.label.lower()} ({a.score}/100): “{a.mail.subject[:150]}” from {a.mail.sender}. {reasons}. {proof}".strip(),
        "gravite": SEVERITY[a.verdict], "regle": f"phishing:{a.case}", "mitre": next((t for t in a.techniques if t.startswith("T1566")), "T1566"),
        "utilisateur": a.mail.to[0][:80] if a.mail.to else None,
    }
    return {k: v for k, v in alert.items() if v}


def send_to_soc(a: Analysis, url: str, token: str) -> int:
    """Create the alert. Returns its number in the SOC."""
    if not url.startswith(("http://", "https://")):
        raise ValueError("The address must start with http:// or https://")
    request = urllib.request.Request(url.rstrip("/") + "/api/alertes", json.dumps(to_soc(a)).encode(),        # noqa: S310
                                     {"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(request, timeout=20) as answer:                                           # noqa: S310
            return json.load(answer)["id"]
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"SOC refused the alert ({error.code}): {error.read().decode(errors='replace')[:300]}") from None
    except urllib.error.URLError as error:
        raise RuntimeError(f"SOC does not answer at {url}: {error.reason}") from None


