from __future__ import annotations

import re
from pathlib import Path

from django import template
from django.utils import timezone as django_timezone

from ..scheduler import next_scheduled_check

register = template.Library()


@register.simple_tag
def next_check_info(settings):
    if not settings:
        return {"available": False}

    marker = Path(settings.storage_root).expanduser().resolve() / ".last_cron_slot"
    try:
        last_slot_ts = float(marker.read_text(encoding="ascii").strip())
    except (FileNotFoundError, ValueError, OSError):
        last_slot_ts = None

    try:
        now = django_timezone.now()
        next_dt = next_scheduled_check(now, settings.schedule_cron)
    except (TypeError, ValueError):
        return {"available": False}

    remaining = max(0, int(next_dt.timestamp() - now.timestamp()))
    try:
        display = django_timezone.localtime(next_dt).strftime(settings.datetime_format)
    except (TypeError, ValueError):
        display = django_timezone.localtime(next_dt).strftime("%d.%m.%Y %H:%M:%S")

    return {
        "available": True,
        "display": display,
        "iso": next_dt.isoformat(),
        "seconds": remaining,
        "last_slot": last_slot_ts,
    }


@register.filter
def log_hash(value):
    if not value:
        return ""
    match = re.search(r"\bhash=([0-9a-fA-F]{64})\b", str(value))
    return match.group(1) if match else ""


@register.filter(name="tr")
def translate(key, lang):
    """{{ "ui.generate"|tr:lang }}"""
    from ..i18n import tr

    return tr(key, lang or "en")


@register.simple_tag
def trf(key, lang, **values):
    """{% trf "ui.changes_count" lang total=report.total %}"""
    from ..i18n import tr

    return tr(key, lang or "en", **values)


@register.inclusion_tag("netbox_libreoxi/inc/health_banner.html", takes_context=True)
def libreoxi_health(context):
    """Green / red bar with the state of the background jobs (and Reload) at the top of every LibreOXI page."""
    from .. import health
    from ..i18n import language_of
    from ..models import LibreOXISettings

    request = context.get("request")
    settings = LibreOXISettings.objects.first()
    lang = language_of(settings)
    state = health.status(settings)
    last = state["last"]
    display = ""
    if last is not None:
        try:
            display = last.strftime(settings.datetime_format)
        except (AttributeError, TypeError, ValueError):
            display = last.strftime("%d.%m.%Y %H:%M")
    can_manage = bool(request is not None and request.user.has_perm("netbox_libreoxi.change_libreoxisettings"))
    build = health.plugin_build()
    return {
        "requirements": health.requirements(build["version"], build["commit"]) if build["version"] else None,
        "state": state, "lang": lang, "last_display": display, "can_reload": can_manage and state["can_repair"],
        "can_manage": can_manage, "build": build,
        "csrf_token": context.get("csrf_token"), "next": request.get_full_path() if request is not None else "",
    }
