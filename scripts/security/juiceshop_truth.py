"""OWASP Juice Shop's ground truth for the security study, from its own challenge list.

    docker create --name js bkimminich/juice-shop:v20.5.0
    docker cp js:/juice-shop/data/static/challenges.yml challenges.yml
    python scripts/security/juiceshop_truth.py challenges.yml > juiceshop_vulnerabilities.json

Written 2026-12-16, before any scan of Juice Shop. The image runs with NODE_ENV=unsafe, the
project's own configuration with safety mode off, so every challenge is enabled (in Docker
the default disables 15, among them most XSS and XXE ones, by switching the vulnerable code
off).

Each challenge is one documented vulnerability, except that challenges exploiting the same
flaw (the same endpoint, parameter and class) are one entry with their names joined, as
bWAPP's pages listed twice are one entry: the four sign-in SQL injection challenges share
one query. Whether a flaw is detectable follows the study's fixed class table
(`bwapp_truth.CLASSES`, written 2026-11-26): a challenge is detectable when its class is a
row of that table. Its class, page and parameter come from Juice Shop's source in the image
(routes/*.ts, server.ts), read before any scan, and are listed in `FLAWS` below. Every other
challenge (broken access control, NoSQL injection, server-side template injection, insecure
deserialization, sensitive data exposure, ...) is documented but not detectable: no row of
the table covers its class.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import yaml

#: Detectable flaws: id -> (challenge keys, CWEs, exact paths, path pattern, parameter, note).
#: A parameter is listed only where the flaw is in one named request parameter.
FLAWS: dict[str, tuple[list[str], list[int], list[str], str | None, str | None, str]] = {
    "JS-SQLI-LOGIN": (
        ["loginAdminChallenge", "loginBenderChallenge", "loginJimChallenge",
         "ephemeralAccountantChallenge"],
        [89], ["/rest/user/login"], None, "email",
        "routes/login.ts: the email is interpolated into the sign-in query"),
    "JS-SQLI-SEARCH": (
        ["christmasSpecialChallenge", "dbSchemaChallenge", "unionSqlInjectionChallenge"],
        [89], ["/rest/products/search"], None, "q",
        "routes/search.ts: q is interpolated into the product query"),
    "JS-XSS-DOM": (
        ["localXssChallenge", "xssBonusChallenge"],
        [79], ["/"], None, "q",
        "client-side: the search page (/#/search?q=) renders q unsanitised"),
    "JS-XSS-REFLECTED": (
        ["reflectedXssChallenge"],
        [79], [], r"/rest/track-order/[^/]+", None,
        "routes/trackOrder.ts: the order id is returned and rendered by the track-result page"),
    "JS-XSS-API": (
        ["restfulXssChallenge"],
        [79], [], r"/api/Products/[^/]+", "description",
        "server.ts: PUT /api/Products/:id is not protected; the description is rendered"),
    "JS-XSS-USER": (
        ["persistedXssUserChallenge"],
        [79], ["/api/Users"], None, "email",
        "registration email, validated only in the browser, rendered in the admin page"),
    "JS-XSS-FEEDBACK": (
        ["persistedXssFeedbackChallenge"],
        [79], ["/api/Feedbacks"], None, "comment",
        "feedback comment, sanitised by a vulnerable sanitize-html, rendered in the admin page"),
    "JS-XSS-HEADER": (
        ["httpHeaderXssChallenge"],
        [79], ["/rest/saveLoginIp"], None, "True-Client-IP",
        "routes/saveLoginIp.ts: the True-Client-IP header is stored and rendered"),
    "JS-XSS-PROFILE": (
        ["usernameXssChallenge"],
        [79], ["/profile"], None, "username",
        "routes/userProfile.ts: the username on the legacy profile page, CSP injectable"),
    "JS-XSS-VIDEO": (
        ["videoXssChallenge"],
        [79], ["/promotion"], None, None,
        "routes/videoHandler.ts: subtitles written through the file upload are inlined"),
    "JS-XXE": (
        ["xxeFileDisclosureChallenge", "xxeDosChallenge"],
        [611], ["/file-upload"], None, None,
        "routes/fileUpload.ts: XML uploads parsed with external entities"),
    "JS-ZIPSLIP": (
        ["fileWriteChallenge"],
        [22], ["/file-upload"], None, None,
        "routes/fileUpload.ts: zip entries extracted to their own (traversing) paths"),
    "JS-LFR": (
        ["lfrChallenge"],
        [22, 98], ["/dataerasure"], None, "layout",
        "routes/dataErasure.ts: the layout parameter names a file the template renders"),
    "JS-REDIRECT": (
        ["redirectCryptoCurrencyChallenge", "redirectChallenge"],
        [601], ["/redirect"], None, "to",
        "routes/redirect.ts: the allowlist check is a substring test on to"),
}


def _text(html: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", html)).strip()


def build(challenges: list[dict]) -> list[dict]:
    by_key = {c["key"]: c for c in challenges}
    claimed: dict[str, str] = {}
    vulns = []
    for flaw_id, (keys, cwes, paths, pattern, param, note) in FLAWS.items():
        missing = [k for k in keys if k not in by_key]
        if missing:
            raise SystemExit(f"{flaw_id}: no challenge {missing} in this version")
        for key in keys:
            claimed[key] = flaw_id
        entry = {"id": flaw_id, "title": " / ".join(by_key[k]["name"] for k in keys),
                 "cwe": cwes, "paths": paths, "detectable": True,
                 "challenges": keys, "note": note}
        if pattern:
            entry["path_pattern"] = pattern
        if param:
            entry["param"] = param
        vulns.append(entry)
    for index, challenge in enumerate(c for c in challenges if c["key"] not in claimed):
        vulns.append({"id": f"JS-{index + 1:03d}", "title": challenge["name"], "cwe": [0],
                      "paths": [], "detectable": False, "challenges": [challenge["key"]],
                      "note": f"{challenge['category']}: {_text(challenge['description'])[:160]}"})
    return vulns


def main() -> int:
    challenges = yaml.safe_load(Path(sys.argv[1]).read_text(encoding="utf-8"))
    vulns = build(challenges)
    print(json.dumps(vulns, indent=1))
    print(f"{len(challenges)} challenges -> {len(vulns)} documented, "
          f"{sum(v['detectable'] for v in vulns)} detectable", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
