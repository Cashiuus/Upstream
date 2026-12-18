"""Notification channels. Each run produces at most one digest per channel."""

from __future__ import annotations

import json
import logging
import smtplib
from collections import defaultdict
from email.message import EmailMessage
from pathlib import Path
from typing import Any

import requests

from .models import Finding, HealthEvent
from .store import now

log = logging.getLogger(__name__)


class Digest:
    def __init__(self, findings: list[Finding], health: list[HealthEvent]):
        self.findings = findings
        self.health = health

    def __bool__(self) -> bool:
        return bool(self.findings or self.health)

    @property
    def subject(self) -> str:
        parts = []
        if self.findings:
            vendors = sorted({f.source.vendor for f in self.findings})
            parts.append(f"{len(self.findings)} new security item(s): {', '.join(vendors)}")
        if self.health:
            parts.append(f"{len(self.health)} source health event(s)")
        return "Upstream: " + "; ".join(parts)

    def grouped(self) -> dict[str, list[Finding]]:
        g: dict[str, list[Finding]] = defaultdict(list)
        for f in self.findings:
            g[f"{f.source.vendor} - {f.source.name}"].append(f)
        return dict(sorted(g.items()))

    def markdown(self, max_per_source: int = 25) -> str:
        lines = []
        for header, fs in self.grouped().items():
            lines.append(f"**{header}**")
            for f in fs[:max_per_source]:
                it = f.item
                title = f"[{it.title}]({it.link})" if it.link else it.title
                date = f" ({it.published})" if it.published else ""
                lines.append(f"- {title}{date}")
            if len(fs) > max_per_source:
                lines.append(f"- ...and {len(fs) - max_per_source} more")
            lines.append("")
        if self.health:
            lines.append("**Source health**")
            for h in self.health:
                icon = "FAILING" if h.kind == "failing" else "RECOVERED"
                lines.append(f"- {icon}: {h.source.name} ({h.source.id}) - {h.detail}")
        return "\n".join(lines).strip()

    def text(self, max_per_source: int = 50) -> str:
        lines = [self.subject, ""]
        for header, fs in self.grouped().items():
            lines.append(header)
            for f in fs[:max_per_source]:
                it = f.item
                lines.append(f"  * {it.title}" + (f" ({it.published})" if it.published else ""))
                if it.link:
                    lines.append(f"    {it.link}")
            if len(fs) > max_per_source:
                lines.append(f"  * ...and {len(fs) - max_per_source} more")
            lines.append("")
        if self.health:
            lines.append("Source health")
            for h in self.health:
                lines.append(f"  * {h.kind.upper()}: {h.source.name} ({h.source.id}) - {h.detail}")
        return "\n".join(lines).rstrip() + "\n"


# --------------------------------------------------------------------------- channels
def _console(cfg: dict[str, Any], d: Digest) -> None:
    print(d.text())


def _jsonl(cfg: dict[str, Any], d: Digest) -> None:
    path = Path(cfg.get("path", "data/alerts.jsonl"))
    path.parent.mkdir(parents=True, exist_ok=True)
    ts = now()
    with path.open("a", encoding="utf-8") as fh:
        for f in d.findings:
            fh.write(json.dumps({
                "ts": ts, "type": "finding", "source": f.source.id, "vendor": f.source.vendor,
                "id": f.item.id, "title": f.item.title, "link": f.item.link, "published": f.item.published,
            }) + "\n")
        for h in d.health:
            fh.write(json.dumps({"ts": ts, "type": "health", "source": h.source.id,
                                 "kind": h.kind, "detail": h.detail}) + "\n")


def _slack_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _slack_link(url: str, text: str) -> str:
    text = _slack_escape(text).replace("|", "∣")
    # Slack link syntax can't carry these; fall back to plain text
    if not url or any(c in url for c in "<>| "):
        return text
    return f"<{url}|{text}>"


SLACK_SECTION_LIMIT = 2900  # Slack caps a section's text at 3000 chars
SLACK_MAX_BLOCKS = 48       # and a message at 50 blocks


def slack_payload(d: Digest, max_per_source: int = 30) -> dict[str, Any]:
    """Build a Slack Block Kit message: header, one section per vendor/source, health."""
    blocks: list[dict[str, Any]] = [
        {"type": "header", "text": {"type": "plain_text", "text": d.subject[:150]}},
    ]

    def add_section(lines: list[str]) -> None:
        chunk = ""
        for line in lines:
            if len(chunk) + len(line) + 1 > SLACK_SECTION_LIMIT:
                blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": chunk}})
                chunk = ""
            chunk += line + "\n"
        if chunk:
            blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": chunk}})

    for header, fs in d.grouped().items():
        lines = [f"*{_slack_escape(header)}*  ({len(fs)} new)"]
        for f in fs[:max_per_source]:
            it = f.item
            date = f"  _{_slack_escape(it.published)}_" if it.published else ""
            lines.append(f"• {_slack_link(it.link, it.title[:250])}{date}")
        if len(fs) > max_per_source:
            lines.append(f"• _...and {len(fs) - max_per_source} more_")
        add_section(lines)

    if d.health:
        lines = [":warning: *Source health*"]
        for h in d.health:
            label = ":red_circle: FAILING" if h.kind == "failing" else ":large_green_circle: RECOVERED"
            lines.append(f"• {label} {_slack_escape(h.source.name)} (`{h.source.id}`): "
                         f"{_slack_escape(h.detail[:400])}")
        add_section(lines)

    if len(blocks) > SLACK_MAX_BLOCKS:
        dropped = len(blocks) - (SLACK_MAX_BLOCKS - 1)
        blocks = blocks[: SLACK_MAX_BLOCKS - 1]
        blocks.append({"type": "context", "elements": [{
            "type": "mrkdwn", "text": f"_{dropped} more section(s) truncated; see the run log / alerts.jsonl_"}]})

    # `text` is the fallback used in notifications and by clients without block support
    return {"text": d.subject, "blocks": blocks, "unfurl_links": False, "unfurl_media": False}


TEAMS_MAX_BYTES = 24_000  # Teams rejects messages over ~28 KB; leave headroom


def _teams_text(text: str) -> str:
    # brackets would be read as Adaptive Card markdown link syntax
    return text.replace("[", "(").replace("]", ")")


def teams_payload(d: Digest, max_per_source: int = 30) -> dict[str, Any]:
    """Adaptive Card for the Teams Workflows template
    "Post to a channel when a webhook request is received"."""
    body: list[dict[str, Any]] = [
        {"type": "TextBlock", "text": _teams_text(d.subject), "weight": "Bolder", "size": "Medium", "wrap": True},
    ]
    blocks: list[dict[str, Any]] = []
    for header, fs in d.grouped().items():
        lines = []
        for f in fs[:max_per_source]:
            it = f.item
            title = _teams_text(it.title[:250])
            entry = f"[{title}]({it.link})" if it.link and " " not in it.link else title
            lines.append(f"- {entry}" + (f" ({it.published})" if it.published else ""))
        if len(fs) > max_per_source:
            lines.append(f"- ...and {len(fs) - max_per_source} more")
        blocks.append({"type": "Container", "separator": True, "spacing": "Medium", "items": [
            {"type": "TextBlock", "text": f"**{_teams_text(header)}** ({len(fs)} new)", "wrap": True},
            {"type": "TextBlock", "text": "\n".join(lines), "wrap": True},
        ]})
    if d.health:
        lines = [f"- **{'FAILING' if h.kind == 'failing' else 'RECOVERED'}** "
                 f"{_teams_text(h.source.name)} ({h.source.id}): {_teams_text(h.detail[:400])}"
                 for h in d.health]
        blocks.append({"type": "Container", "separator": True, "style": "warning", "items": [
            {"type": "TextBlock", "text": "**Source health**", "wrap": True},
            {"type": "TextBlock", "text": "\n".join(lines), "wrap": True},
        ]})

    def wrap(items: list[dict[str, Any]]) -> dict[str, Any]:
        return {"type": "message", "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard", "version": "1.4",
                        "msteams": {"width": "Full"}, "body": items},
        }]}

    kept = list(body)
    for i, b in enumerate(blocks):
        if len(json.dumps(wrap(kept + [b]))) > TEAMS_MAX_BYTES:
            kept.append({"type": "TextBlock", "isSubtle": True, "wrap": True,
                         "text": f"_{len(blocks) - i} more section(s) truncated; see the run log / alerts.jsonl_"})
            break
        kept.append(b)
    return wrap(kept)


def _webhook(cfg: dict[str, Any], d: Digest) -> None:
    url = cfg.get("url")
    if not url:
        # loud on purpose: a silently disabled channel looks like "no new patches"
        raise ValueError("webhook url is empty (is the secret / environment variable set?)")
    fmt = cfg.get("format", "slack")
    if fmt == "slack":
        payload = slack_payload(d)
    elif fmt == "discord":
        payload = {"content": f"**{d.subject}**\n{d.markdown()}"[:1990]}
    elif fmt == "teams":
        payload = teams_payload(d)
    else:  # generic JSON
        payload = {
            "subject": d.subject,
            "text": d.text(),
            "findings": [{"source": f.source.id, "vendor": f.source.vendor, **f.item.__dict__} for f in d.findings],
            "health": [{"source": h.source.id, "kind": h.kind, "detail": h.detail} for h in d.health],
        }
    try:
        r = requests.post(url, json=payload, timeout=20)
    except requests.RequestException as exc:
        # requests' messages embed the url path, which for webhooks is the secret
        raise RuntimeError(f"{fmt} webhook request failed: {type(exc).__name__}") from None
    if r.status_code >= 400:
        # never log the url itself: for webhooks the url *is* the secret
        raise RuntimeError(f"{fmt} webhook returned HTTP {r.status_code}: {r.text[:200]}")


def _email(cfg: dict[str, Any], d: Digest) -> None:
    msg = EmailMessage()
    msg["Subject"] = d.subject
    msg["From"] = cfg["from"]
    to = cfg["to"]
    msg["To"] = ", ".join(to) if isinstance(to, list) else to
    msg.set_content(d.text())
    host, port = cfg.get("host", "localhost"), int(cfg.get("port", 587))
    if cfg.get("ssl"):
        smtp = smtplib.SMTP_SSL(host, port, timeout=30)
    else:
        smtp = smtplib.SMTP(host, port, timeout=30)
        if cfg.get("starttls", True):
            smtp.starttls()
    with smtp:
        if cfg.get("username"):
            smtp.login(cfg["username"], cfg.get("password", ""))
        smtp.send_message(msg)


CHANNELS = {"console": _console, "jsonl": _jsonl, "webhook": _webhook, "email": _email}


REMOTE = {"webhook", "email"}


def _unconfigured(ch: dict[str, Any]) -> bool:
    if ch.get("type") == "webhook":
        return not ch.get("url")
    if ch.get("type") == "email":
        return not (ch.get("host") and ch.get("to"))
    return False


def send(channels: list[dict[str, Any]], digest: Digest) -> list[str]:
    """Deliver to every enabled channel. Returns a list of error strings (empty = all ok).

    A channel marked `optional: true` whose url/host is empty (secret not set) is
    skipped. If remote channels are configured but none of them delivered, that's
    an error: a monitor that silently notifies nobody is worse than one that fails.
    """
    errors = []
    remote_configured = remote_delivered = 0
    for ch in channels:
        if not ch.get("enabled", True):
            continue
        kind = ch.get("type")
        name = ch.get("name", kind)
        fn = CHANNELS.get(kind)
        if fn is None:
            errors.append(f"unknown channel type {kind!r}")
            continue
        if kind in REMOTE:
            remote_configured += 1
            if ch.get("optional") and _unconfigured(ch):
                log.info("channel %s not configured (optional); skipping", name)
                continue
        try:
            fn(ch, digest)
            if kind in REMOTE:
                remote_delivered += 1
        except Exception as exc:  # keep going; one bad channel must not block others
            log.error("channel %s failed: %s", name, exc)
            errors.append(f"{name}: {exc}")
    if remote_configured and not remote_delivered and not errors:
        errors.append("no remote notification channel is configured (set SLACK_WEBHOOK_URL "
                      "and/or TEAMS_WEBHOOK_URL)")
    return errors
