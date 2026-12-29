"""Check the DKIM signature again, with the public key published by the domain."""
from __future__ import annotations

import re

from . import checks
from .analysis import Analysis
from .domains import registered


def verify(a: Analysis, dns=None) -> None:
    """Replace the DKIM result of the file by our own. Without a signature, nothing changes."""
    import dkim
    signatures = [v for k, v in a.mail.headers if k.lower() == "dkim-signature"]
    if not signatures:
        return
    options = {"dnsfunc": dns} if dns else {}
    raw = re.sub(rb"\AFrom [^\r\n]*\r?\n", b"", a.mail.raw)
    results = []
    for n, signature in enumerate(signatures):
        domain = m[1].lower() if (m := re.search(r"\bd\s*=\s*([\w.-]+)", signature)) else ""
        try:
            good = dkim.DKIM(raw).verify(idx=n, **options)
        except dkim.DKIMException:
            good = False
        results.append((good, registered(domain) == registered(a.mail.sender_domain), domain))
    good, _, domain = max(results)
    a.auth.dkim, a.auth.dkim_domain = ("pass", domain) if good else ("fail", "")
    a.auth.checked_by = a.auth.checked_by or "this program"
    a.findings = sorted([f for f in a.findings if f.code not in SENDER] + checks.sender(a.mail, a.auth), key=lambda f: -f.points)


SENDER = {"no_sender", "dmarc_fail", "spf_dkim_fail", "no_auth", "sender_imitates", "name_is_address", "name_is_brand", "reply_elsewhere",
          "bad_sender", "free_sender", "cheap_sender", "hidden_reader", "symbols"}
