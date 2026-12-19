"""Notification channels. Each run produces at most one digest per channel."""

from __future__ import annotations

import json
import logging
import smtplib
from collections import defaultdict
from dataclasses import dataclass
from email.message import EmailMessage
from pathlib import Path
from typing import Any

import requests

from . import severity as sev
from .models import Finding, HealthEvent
from .store import now

log = logging.getLogger(__name__)


LIST_ALL_UP_TO = 5   # groups this small are listed in full
MAX_LISTED = 8       # bigger groups: list at most this many critical/high items


@dataclass
class GroupView:
    """What a chat message shows for one source: a headline, a few items, the rest as a count."""
    count: int
    headline: str        # "50 new · 2 critical, 6 high, 38 medium, 4 low"
    listed: list[Finding]
    rest: str            # "...and 42 more (38 medium, 4 low)", or ""
    page: str            # where to see them all (source's `page:` option), or ""


def summarize(fs: list[Finding]) -> GroupView:
    ordered = sev.by_severity(fs)
    phrase = sev.count_phrase(sev.counts(fs))
    headline = f"{len(fs)} new" + (f" \u00b7 {phrase}" if phrase else "")
    page = fs[0].source.options.get("page", "") if fs else ""
    if len(fs) <= LIST_ALL_UP_TO:
        return GroupView(len(fs), headline, ordered, "", "")
    if phrase:
        listed = [f for f in ordered if sev.of(f) in ("critical", "high")][:MAX_LISTED]
    else:
        listed = ordered[:LIST_ALL_UP_TO]
    rest_fs = ordered[len(listed):]
    rest = ""
    if rest_fs:
        rest = f"...and {len(rest_fs)} more"
        rp = sev.count_phrase(sev.counts(rest_fs))
        if rp:
            rest += f" ({rp})"
    return GroupView(len(fs), headline, listed, rest, page)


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

    def markdown(self) -> str:
        lines = []
        for header, fs in self.grouped().items():
            v = summarize(fs)
            lines.append(f"**{header}** ({v.headline})")
            for f in v.listed:
                it = f.item
                title = f"[{it.title}]({it.link})" if it.link else it.title
                lines.append(f"- {title}")
            if v.rest:
                lines.append(f"- {v.rest}" + (f" - [view all]({v.page})" if v.page else ""))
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


def slack_payload(d: Digest) -> dict[str, Any]:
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
        v = summarize(fs)
        lines = [f"*{_slack_escape(header)}*  ({_slack_escape(v.headline)})"]
        for f in v.listed:
            lines.append(f"\u2022 {_slack_link(f.item.link, f.item.title[:250])}")
        if v.rest:
            more = _slack_escape(v.rest)
            if v.page:
                more += f" \u00b7 {_slack_link(v.page, 'view all')}"
            lines.append(f"\u2022 _{more}_")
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


def teams_payload(d: Digest) -> dict[str, Any]:
    """Adaptive Card for the Teams Workflows template
    "Post to a channel when a webhook request is received"."""
    body: list[dict[str, Any]] = [
        {"type": "TextBlock", "text": _teams_text(d.subject), "weight": "Bolder", "size": "Medium", "wrap": True},
    ]
    blocks: list[dict[str, Any]] = []
    for header, fs in d.grouped().items():
        v = summarize(fs)
        lines = []
        for f in v.listed:
            it = f.item
            title = _teams_text(it.title[:250])
            lines.append("- " + (f"[{title}]({it.link})" if it.link and " " not in it.link else title))
        if v.rest:
            more = _teams_text(v.rest)
            if v.page and " " not in v.page:
                more += f" \u00b7 [view all]({v.page})"
            lines.append(f"- _{more}_")
        blocks.append({"type": "Container", "separator": True, "spacing": "Medium", "items": [
            {"type": "TextBlock", "text": f"**{_teams_text(header)}** ({_teams_text(v.headline)})", "wrap": True},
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


# --------------------------------------------------------------------------- briefs / notices
def _post(url: str, fmt: str, payload: dict[str, Any]) -> None:
    try:
        r = requests.post(url, json=payload, timeout=20)
    except requests.RequestException as exc:
        raise RuntimeError(f"{fmt} webhook request failed: {type(exc).__name__}") from None
    if r.status_code >= 400:
        raise RuntimeError(f"{fmt} webhook returned HTTP {r.status_code}: {r.text[:200]}")


def _style(style: dict[str, Any] | None) -> tuple[dict[str, Any] | None, str | None]:
    from .brief import EXPOSURE_CALLOUT, PRIORITY_STYLE

    style = style or {}
    return PRIORITY_STYLE.get(style.get("priority")), EXPOSURE_CALLOUT.get(style.get("exposure"))


def _slack_message(title: str, md: str, footer: str = "", style: dict[str, Any] | None = None) -> dict[str, Any]:
    """Header (+ internet-facing callout) on top; the body in an attachment whose
    side bar is coloured by priority."""
    from .brief import to_slack_mrkdwn

    pstyle, callout = _style(style)
    head = f"{pstyle['emoji']} {pstyle['label']} \u00b7 {title}" if pstyle else title
    top: list[dict[str, Any]] = [{"type": "header", "text": {"type": "plain_text", "text": head[:150]}}]
    if callout:
        top.append({"type": "section", "text": {"type": "mrkdwn",
                                                 "text": f":rotating_light: *{_slack_escape(callout)}*"}})

    body: list[dict[str, Any]] = []
    chunk = ""
    for line in to_slack_mrkdwn(md).splitlines():
        if len(chunk) + len(line) + 1 > SLACK_SECTION_LIMIT:
            body.append({"type": "section", "text": {"type": "mrkdwn", "text": chunk}})
            chunk = ""
        chunk += line + "\n"
    if chunk.strip():
        body.append({"type": "section", "text": {"type": "mrkdwn", "text": chunk}})
    if footer:
        body.append({"type": "context", "elements": [{"type": "mrkdwn", "text": _slack_escape(footer)}]})
    body = body[: SLACK_MAX_BLOCKS - len(top)]

    payload: dict[str, Any] = {"text": head, "blocks": top, "unfurl_links": False, "unfurl_media": False}
    if pstyle:
        payload["attachments"] = [{"color": pstyle["color"], "blocks": body}]
    else:
        payload["blocks"] = top + body
    return payload


def _teams_message(title: str, md: str, footer: str = "", style: dict[str, Any] | None = None) -> dict[str, Any]:
    """Coloured priority banner, then an internet-facing callout, then the brief."""
    from .brief import to_teams_markdown

    pstyle, callout = _style(style)
    head = f"{pstyle['label']} \u00b7 {title}" if pstyle else title
    body: list[dict[str, Any]] = [{
        "type": "Container", "style": pstyle["teams"] if pstyle else "emphasis", "bleed": True,
        "items": [{"type": "TextBlock", "text": _teams_text(head), "weight": "Bolder", "size": "Large",
                   "wrap": True}],
    }]
    if callout:
        body.append({"type": "Container", "style": "attention", "spacing": "Small", "items": [
            {"type": "TextBlock", "text": f"\u26a0 **{callout}**", "wrap": True}]})
    body.append({"type": "TextBlock", "text": to_teams_markdown(md)[:TEAMS_MAX_BYTES - 3000], "wrap": True})
    if footer:
        body.append({"type": "TextBlock", "text": footer, "isSubtle": True, "size": "Small", "wrap": True})
    return {"type": "message", "attachments": [{
        "contentType": "application/vnd.microsoft.card.adaptive",
        "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                    "version": "1.4", "msteams": {"width": "Full"}, "body": body}}]}


def send_text(channels: list[dict[str, Any]], title: str, md: str, footer: str = "",
              kind: str = "notice", meta: dict[str, Any] | None = None,
              style: dict[str, Any] | None = None) -> list[str]:
    """Send a free-form markdown message (a brief or a short notice) to every channel.

    Console output shows only the title unless the channel sets `show_briefs: true`:
    in GitHub Actions the console is a public log. JSONL gets metadata only.
    """
    errors = []
    for ch in channels:
        if not ch.get("enabled", True):
            continue
        kind_ = ch.get("type")
        name = ch.get("name", kind_)
        try:
            if kind_ == "console":
                print(f"\n[{kind}] {title}")
                if ch.get("show_briefs"):
                    print(md + (f"\n\n{footer}" if footer else ""))
            elif kind_ == "jsonl":
                path = Path(ch.get("path", "data/alerts.jsonl"))
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps({"ts": now(), "type": kind, "title": title, **(meta or {})}) + "\n")
            elif kind_ == "webhook":
                url = ch.get("url")
                if not url:
                    continue  # unconfigured channel; the digest path already reports this
                fmt = ch.get("format", "slack")
                if fmt == "slack":
                    payload = _slack_message(title, md, footer, style)
                elif fmt == "teams":
                    payload = _teams_message(title, md, footer, style)
                elif fmt == "discord":
                    payload = {"content": f"**{title}**\n{md}\n{footer}"[:1990]}
                else:
                    # meta (model, cost) is for the JSONL log only, not for message recipients
                    payload = {"subject": title, "text": md, "footer": footer, "kind": kind}
                _post(url, fmt, payload)
            elif kind_ == "email":
                msg = EmailMessage()
                msg["Subject"] = f"[Upstream] {title}"
                msg["From"] = ch["from"]
                to = ch["to"]
                msg["To"] = ", ".join(to) if isinstance(to, list) else to
                msg.set_content(md + (f"\n\n{footer}" if footer else ""))
                host, port = ch.get("host", "localhost"), int(ch.get("port", 587))
                smtp = smtplib.SMTP_SSL(host, port, timeout=30) if ch.get("ssl") else smtplib.SMTP(host, port, timeout=30)
                with smtp:
                    if not ch.get("ssl") and ch.get("starttls", True):
                        smtp.starttls()
                    if ch.get("username"):
                        smtp.login(ch["username"], ch.get("password", ""))
                    smtp.send_message(msg)
        except Exception as exc:
            log.error("channel %s failed sending %s: %s", name, kind, exc)
            errors.append(f"{name}: {exc}")
    return errors


def send_brief(channels: list[dict[str, Any]], vendor: str, result) -> list[str]:
    from .brief import classify

    priority, exposure = classify(result.text)
    # model and cost go to the run log (brief.run_auto / cmd_brief) and JSONL, not to readers
    footer = "Verify before taking action."
    # meta goes to the JSONL log (public state branch): no priority/exposure there,
    # since with environment notes they can reveal which products you run
    return send_text(channels, f"Remediation brief: {vendor}", result.text, footer, kind="brief",
                     meta={"vendor": vendor, "model": result.model, "cost_usd": result.cost_usd},
                     style={"priority": priority, "exposure": exposure})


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
