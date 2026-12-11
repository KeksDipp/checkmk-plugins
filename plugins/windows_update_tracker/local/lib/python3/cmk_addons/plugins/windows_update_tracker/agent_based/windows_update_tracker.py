#!/usr/bin/env python3
# Copyright (C) 2026 Alexander Thomsen
# License: GNU General Public License v2.0 (see LICENSE)
# https://github.com/KeksDipp/checkmk-plugins
"""Check plugins for the windows_update_tracker agent section.

Services:
  * Windows Updates pending  - per-update age thresholds, filters, search freshness
  * Windows Update reboot    - pending reboot with age thresholds
  * Windows Update failures  - failed/aborted installations in a lookback window
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from cmk.agent_based.v2 import (
    AgentSection,
    CheckPlugin,
    CheckResult,
    DiscoveryResult,
    Metric,
    Result,
    Service,
    State,
    StringTable,
    check_levels,
    render,
)

DAY = 86400.0

CLASSIFICATION_TITLES = {
    "security": "Security Updates",
    "critical": "Critical Updates",
    "definition": "Definition Updates",
    "driver": "Drivers",
    "feature_pack": "Feature Packs",
    "service_pack": "Service Packs",
    "tool": "Tools",
    "update_rollup": "Update Rollups",
    "update": "Updates",
    "upgrade": "Upgrades",
    "other": "Other",
}

_DISM_HINT = "run DISM /Online /Cleanup-Image /RestoreHealth and sfc /scannow"

# Frequent Windows Update / servicing stack (CBS) error codes -> short explanation
HRESULT_TEXTS = {
    "0x80073712": f"component store is corrupted, {_DISM_HINT}",
    "0x800F0831": f"component store is corrupted (missing package), {_DISM_HINT}",
    "0x800F081F": f"source files for the repair are missing, {_DISM_HINT}",
    "0x800F0922": (
        "servicing stack could not install the update (e.g. System Reserved partition full)"
    ),
    "0x80070422": "Windows Update service is disabled",
    "0x8024001E": "Windows Update service was stopped during the operation",
    "0x8024002E": "access to Windows Update is disabled by policy",
    "0x80240016": "another installation is in progress",
    "0x80004004": "operation was aborted",
    "0x8024402C": "update server name could not be resolved (DNS/proxy)",
    "0x80072EE2": "connection to the update server timed out",
    "0x80072EFD": "could not connect to the update server",
    "0x80240438": "update server is not reachable",
    "0x80244017": "update server denied access (HTTP 401)",
    "0x80244019": "update server returned HTTP 404 (check the WSUS URL)",
    "0x80244022": "update server is unavailable (HTTP 503)",
}


def _norm_hresult(code: str) -> str:
    code = code.strip()
    return "0x" + code[2:].upper() if code[:2].lower() == "0x" else code.upper()


def hresult_text(hresult: str | None) -> str:
    """'0x80073712 (component store is corrupted, ...)' or the bare code."""
    if not hresult:
        return ""
    code = hresult.strip()
    if text := HRESULT_TEXTS.get(_norm_hresult(code)):
        return f"{code} ({text})"
    return code


DEFENDER_PLATFORM_REGEXES = [r"\bKB4052623\b", r"antimalware platform"]
MSRT_REGEXES = [r"\bKB890830\b", r"Malicious Software Removal Tool"]


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Update:
    id: str
    kb: tuple[str, ...]
    title: str
    classification: str
    severity: str
    published: int | None
    first_seen: int | None
    downloaded: bool = False
    optional: bool = False

    @property
    def label(self) -> str:
        return ", ".join(self.kb) if self.kb else self.title[:60]

    @property
    def display(self) -> str:
        """KB number(s) and title, or only the title for updates without KB (e.g. drivers)."""
        return f"{', '.join(self.kb)} - {self.title}" if self.kb else self.title


@dataclass(frozen=True)
class HistoryEntry:
    id: str
    kb: tuple[str, ...]
    title: str
    classification: str
    date: int
    result: str
    hresult: str


@dataclass
class Section:
    meta: Mapping[str, Any] = field(default_factory=dict)
    pending: list[Update] = field(default_factory=list)
    reboot: Mapping[str, Any] | None = None
    history: list[HistoryEntry] = field(default_factory=list)


def _int_or_none(value: object) -> int | None:
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _kb_tuple(value: object) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,) if value else ()
    if isinstance(value, list):
        return tuple(str(v) for v in value if v)
    return ()


def _str_or_none(value: object) -> str | None:
    return None if value is None else str(value)


def _clean_meta(data: Mapping[str, Any]) -> dict[str, Any]:
    meta = dict(data)
    for key in ("error", "hresult", "source", "wu_start_type", "history_error", "plugin_version"):
        meta[key] = _str_or_none(meta.get(key))
    meta["search_ok"] = meta.get("search_ok") is True
    meta["search_aborted"] = meta.get("search_aborted") is True
    tiw = meta.get("tiworker")
    meta["tiworker"] = tiw if isinstance(tiw, dict) else None
    for key in ("skipped_updates", "skipped_history", "search_timeout"):
        meta[key] = _int_or_none(meta.get(key)) or 0
    return meta


def _clean_reboot(data: Mapping[str, Any]) -> dict[str, Any]:
    reboot = dict(data)
    reboot["required"] = reboot.get("required") is True
    sources = reboot.get("sources")
    reboot["sources"] = [str(s) for s in sources if s] if isinstance(sources, list) else []
    return reboot


def parse_windows_update_tracker(string_table: StringTable) -> Section | None:
    section = Section()
    found_meta = False
    for line in string_table:
        if not line or not line[0].strip():
            continue
        try:
            data = json.loads(line[0])
        except json.JSONDecodeError:
            continue
        if not isinstance(data, dict):
            continue
        kind = data.get("type")
        if kind == "meta":
            section.meta = _clean_meta(data)
            found_meta = True
        elif kind == "pending":
            section.pending.append(
                Update(
                    id=str(data.get("id", "")),
                    kb=_kb_tuple(data.get("kb")),
                    title=str(data.get("title", "")),
                    classification=str(data.get("classification") or "other"),
                    severity=str(data.get("severity") or ""),
                    published=_int_or_none(data.get("published")),
                    first_seen=_int_or_none(data.get("first_seen")),
                    downloaded=bool(data.get("downloaded")),
                    # Older agent plugins do not send these fields -> not optional
                    optional=data.get("auto_select") is False or data.get("browse_only") is True,
                )
            )
        elif kind == "reboot":
            section.reboot = _clean_reboot(data)
        elif kind == "history":
            date = _int_or_none(data.get("date"))
            if date is None:
                continue
            section.history.append(
                HistoryEntry(
                    id=str(data.get("id", "")),
                    kb=_kb_tuple(data.get("kb")),
                    title=str(data.get("title", "")),
                    classification=str(data.get("classification") or "other"),
                    date=date,
                    result=str(data.get("result", "")),
                    hresult=str(data.get("hresult", "")),
                )
            )
    return section if found_meta else None


agent_section_windows_update_tracker = AgentSection(
    name="windows_update_tracker",
    parse_function=parse_windows_update_tracker,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _matches_any(update: Update, regexes: Iterable[str]) -> bool:
    text = " ".join([update.title, *update.kb])
    return any(re.search(rx, text, re.IGNORECASE) for rx in regexes if rx)


DEFAULT_FILTERS = ["msrt", "optional", "class_definition"]


def _filters(params: Mapping[str, Any]) -> set[str]:
    """Selected filters; also reads the separate options of 1.0.0-beta.1 to beta.3
    (only rules that were not migrated by the GUI yet contain these keys)."""
    if not any(
        k in params
        for k in ("ignore_classifications", "ignore_defender", "ignore_msrt", "ignore_optional")
    ):
        return set(params.get("filters", DEFAULT_FILTERS))
    classes = set(params.get("ignore_classifications", ["definition"]))
    if params.get("ignore_defender", True):
        classes.add("definition")
    result = {f"class_{c}" for c in classes}
    if params.get("ignore_msrt", True):
        result.add("msrt")
    if params.get("ignore_optional", True):
        result.add("optional")
    return result


def _filter_reason(update: Update, filters: set[str], regexes: Iterable[str]) -> str | None:
    """Why an update is filtered (first matching filter), or None if it counts."""
    if "defender_platform" in filters and _matches_any(update, DEFENDER_PLATFORM_REGEXES):
        return "Defender platform"
    if "msrt" in filters and _matches_any(update, MSRT_REGEXES):
        return "MSRT"
    if "optional" in filters and update.optional:
        return "optional"
    if f"class_{update.classification}" in filters:
        return "classification"
    if _matches_any(update, regexes):
        return "title/KB pattern"
    return None


def _normalize_kbs(kbs: Iterable[str]) -> set[str]:
    result = set()
    for kb in kbs:
        kb = kb.strip().upper()
        if not kb:
            continue
        result.add(kb if kb.startswith("KB") else f"KB{kb}")
    return result


def _rule_matches(rule: Mapping[str, Any], update: Update) -> bool:
    if (classes := rule.get("classifications")) and update.classification not in classes:
        return False
    if (sevs := rule.get("severities")) and (update.severity or "unspecified") not in sevs:
        return False
    if (rx := rule.get("title_regex")) and not re.search(rx, update.title, re.IGNORECASE):
        return False
    if kbs := rule.get("kbs"):
        if not _normalize_kbs(kbs) & {k.upper() for k in update.kb}:
            return False
    return True


def _evaluate_age(age: float | None, levels: object) -> State:
    if age is None or not isinstance(levels, tuple) or levels[0] != "fixed":
        return State.OK
    warn, crit = levels[1]
    if age >= crit:
        return State.CRIT
    if age >= warn:
        return State.WARN
    return State.OK


_STATE_MARK = {State.OK: "", State.WARN: " (!)", State.CRIT: " (!!)", State.UNKNOWN: " (?)"}


def _fmt_age(seconds: float | None) -> str:
    if seconds is None:
        return "n/a"
    if seconds >= DAY:  # whole days are enough for update ages
        days = int(seconds // DAY)
        return f"{days} day{'s' if days != 1 else ''}"
    return render.timespan(max(seconds, 0))


def _tiworker_text(meta: Mapping[str, Any], now: float) -> str:
    """', TiWorker running for 3 hours 12 minutes (CPU 2 hours 40 minutes)' or ''."""
    tiw = meta.get("tiworker")
    if not tiw or tiw.get("running") is not True:
        return ""
    text = ", TiWorker running"
    if (started := _int_or_none(tiw.get("started"))) is not None:
        text += f" for {render.timespan(max(now - started, 0))}"
    if (cpu := _int_or_none(tiw.get("cpu_seconds"))) is not None:
        text += f" (CPU {render.timespan(cpu)})"
    if (procs := _int_or_none(tiw.get("processes"))) and procs > 1:
        text += f", {procs} processes"
    return text


# ---------------------------------------------------------------------------
# Service 1: pending updates
# ---------------------------------------------------------------------------


def discover_windows_update_tracker(section: Section) -> DiscoveryResult:
    yield Service()


def check_windows_update_tracker(params: Mapping[str, Any], section: Section) -> CheckResult:
    now = time.time()
    meta = section.meta

    # --- search status / freshness -------------------------------------------------
    if not meta.get("search_ok"):
        err = meta.get("error") or "unknown error"
        hres = meta.get("hresult") or ""
        if hres and hres not in err:
            hres = f" ({hresult_text(hres)})"
        elif (code := re.search(r"0x[0-9A-Fa-f]{8}", err)) and _norm_hresult(
            code.group(0)
        ) in HRESULT_TEXTS:
            hres = f" - {hresult_text(code.group(0))}"
        else:
            hres = ""
        yield Result(
            state=State(params.get("search_error_state", 1)),
            summary=f"Windows Update search failed: {err}{hres}{_tiworker_text(meta, now)}",
        )
    if (last_success := _int_or_none(meta.get("last_success"))) is not None:
        yield from check_levels(
            now - last_success,
            levels_upper=params.get("search_age"),
            render_func=render.timespan,
            label="Last successful search",
            notice_only=True,
        )
    else:
        yield Result(
            state=State(params.get("search_error_state", 1)),
            summary="No successful Windows Update search yet",
        )

    # --- evaluate updates ----------------------------------------------------------
    filters = _filters(params)
    regexes = params.get("ignore_title_regexes", [])
    age_rules = params.get("age_rules", [])
    default_rule = params.get("default_rule", {})

    active: list[tuple[Update, State, str]] = []
    filtered: list[tuple[Update, str]] = []
    oldest_age: float | None = None

    for upd in section.pending:
        if reason := _filter_reason(upd, filters, regexes):
            filtered.append((upd, reason))
            continue
        rule = next((r for r in age_rules if _rule_matches(r, upd)), default_rule)
        basis = rule.get("age_basis", "first_seen")
        seen_age = now - upd.first_seen if upd.first_seen else None
        pub_age = now - upd.published if upd.published else None
        age = seen_age if basis == "first_seen" else pub_age
        state = _evaluate_age(age, rule.get("levels"))
        if seen_age is not None:
            oldest_age = seen_age if oldest_age is None else max(oldest_age, seen_age)

        cls_title = CLASSIFICATION_TITLES.get(upd.classification, upd.classification)
        sev = f", {upd.severity.capitalize()}" if upd.severity else ""
        rule_name = rule.get("name") or ("default" if rule is default_rule else "rule")
        line = (
            f"{upd.display} ({cls_title}{sev}) - "
            f"seen {_fmt_age(seen_age)}, published {_fmt_age(pub_age)} ago "
            f"[{'first seen' if basis == 'first_seen' else 'published'}, {rule_name}]"
            f"{_STATE_MARK[state]}"
        )
        active.append((upd, state, line))

    worst = State.worst(*(s for _u, s, _l in active)) if active else State.OK
    count = len(active)

    summary = f"{count} pending update{'s' if count != 1 else ''}"
    if filtered:
        summary += f" ({len(filtered)} filtered)"
    by_state = {st: [u.label for u, s, _l in active if s is st] for st in (State.CRIT, State.WARN)}
    details_parts = []
    if by_state[State.CRIT]:
        details_parts.append(f"CRIT: {', '.join(by_state[State.CRIT])}")
    if by_state[State.WARN]:
        details_parts.append(f"WARN: {', '.join(by_state[State.WARN])}")
    if details_parts:
        summary += " - " + "; ".join(details_parts)
    yield Result(state=worst, summary=summary)

    if count_levels := params.get("levels_count"):
        yield from check_levels(
            count,
            levels_upper=count_levels,
            metric_name="windows_updates_pending",
            render_func=lambda v: f"{int(v)}",
            label="Pending updates",
            notice_only=True,
        )
    else:
        yield Metric("windows_updates_pending", count)

    if oldest_age is not None:
        yield Result(state=State.OK, summary=f"Oldest: {_fmt_age(oldest_age)}")
    yield Metric("windows_updates_oldest_age", oldest_age or 0.0)
    yield Metric("windows_updates_filtered", len(filtered))

    if skipped := meta.get("skipped_updates"):
        yield Result(
            state=State.OK,
            summary=f"{skipped} update{'s' if skipped != 1 else ''} could not be read (skipped)",
        )
    if source := meta.get("source"):
        yield Result(state=State.OK, notice=f"Update source: {source}")
    if (start_type := meta.get("wu_start_type")) == "Disabled":
        yield Result(state=State.WARN, summary="Windows Update service is disabled")
    elif start_type:
        yield Result(state=State.OK, notice=f"Windows Update service start type: {start_type}")

    # Long output: one update per line, pending first (worst state on top), then filtered
    if active:
        yield Result(state=State.OK, notice=f"Pending updates ({count}):")
        for _u, _s, line in sorted(active, key=lambda t: t[1].value, reverse=True):
            yield Result(state=State.OK, notice=f"- {line}")
    if filtered:
        yield Result(state=State.OK, notice=f"Filtered updates ({len(filtered)}):")
        for upd, reason in filtered:
            cls_title = CLASSIFICATION_TITLES.get(upd.classification, upd.classification)
            yield Result(state=State.OK, notice=f"- {upd.display} ({cls_title}) [{reason}]")


check_plugin_windows_update_tracker = CheckPlugin(
    name="windows_update_tracker",
    service_name="Windows Updates pending",
    sections=["windows_update_tracker"],
    discovery_function=discover_windows_update_tracker,
    check_function=check_windows_update_tracker,
    check_ruleset_name="windows_update_tracker_pending",
    check_default_parameters={
        "default_rule": {
            "age_basis": "first_seen",
            "levels": ("fixed", (2 * DAY, 7 * DAY)),
        },
        "age_rules": [],
        "filters": DEFAULT_FILTERS,
        "ignore_title_regexes": [],
        "search_age": ("fixed", (2 * DAY, 7 * DAY)),
        "search_error_state": 1,
    },
)


# ---------------------------------------------------------------------------
# Service 2: pending reboot
# ---------------------------------------------------------------------------


def discover_windows_update_tracker_reboot(section: Section) -> DiscoveryResult:
    if section.reboot is not None:
        yield Service()


def check_windows_update_tracker_reboot(params: Mapping[str, Any], section: Section) -> CheckResult:
    reboot = section.reboot
    if reboot is None:
        yield Result(state=State.UNKNOWN, summary="No reboot information in agent output")
        return
    if not reboot.get("required"):
        yield Result(state=State.OK, summary="No reboot pending")
        yield Metric("windows_update_reboot_age", 0.0)
        return

    sources = ", ".join(reboot.get("sources") or []) or "unknown"
    since = _int_or_none(reboot.get("since"))
    if since is None:
        yield Result(state=State.OK, summary=f"Reboot pending (source: {sources})")
        return
    yield from check_levels(
        max(time.time() - since, 0.0),
        levels_upper=params.get("levels"),
        metric_name="windows_update_reboot_age",
        render_func=render.timespan,
        label="Reboot pending for",
    )
    yield Result(state=State.OK, notice=f"Detected via: {sources}")
    yield Result(state=State.OK, notice=f"Pending since: {render.datetime(since)}")


check_plugin_windows_update_tracker_reboot = CheckPlugin(
    name="windows_update_tracker_reboot",
    service_name="Windows Update reboot",
    sections=["windows_update_tracker"],
    discovery_function=discover_windows_update_tracker_reboot,
    check_function=check_windows_update_tracker_reboot,
    check_ruleset_name="windows_update_tracker_reboot",
    check_default_parameters={"levels": ("fixed", (1 * DAY, 3 * DAY))},
)


# ---------------------------------------------------------------------------
# Service 3: failed installations
# ---------------------------------------------------------------------------


def discover_windows_update_tracker_failures(section: Section) -> DiscoveryResult:
    yield Service()


def _succeeded_later(entry: HistoryEntry, history: Sequence[HistoryEntry]) -> bool:
    kbs = set(entry.kb)
    for other in history:
        if other.date <= entry.date or other.result not in ("succeeded", "succeeded_with_errors"):
            continue
        if (entry.id and other.id == entry.id) or (kbs and kbs & set(other.kb)):
            return True
    return False


def _hidden_text(resolved: int, not_pending: int) -> str:
    parts = []
    if resolved:
        parts.append(f"{resolved} installed successfully later")
    if not_pending:
        parts.append(f"{not_pending} replaced or no longer offered")
    return ", ".join(parts)


def check_windows_update_tracker_failures(
    params: Mapping[str, Any], section: Section
) -> CheckResult:
    now = time.time()
    lookback = params.get("lookback", 30 * DAY)
    ignore_resolved = params.get("ignore_if_succeeded_later", True)
    # Only trust "no longer pending" if there ever was a successful search
    ignore_not_pending = params.get("ignore_if_not_pending", True) and bool(
        section.meta.get("last_success")
    )
    pending_ids = {u.id for u in section.pending if u.id}
    pending_kbs = {kb for u in section.pending for kb in u.kb}
    fail_state = State(params.get("state", 1))

    failures: list[HistoryEntry] = []
    resolved = 0
    not_pending = 0
    for entry in section.history:
        if entry.result not in ("failed", "aborted") or now - entry.date > lookback:
            continue
        if ignore_resolved and _succeeded_later(entry, section.history):
            resolved += 1
            continue
        if ignore_not_pending and entry.id not in pending_ids and not (set(entry.kb) & pending_kbs):
            not_pending += 1
            continue
        failures.append(entry)

    window = f"{lookback / DAY:g} days" if lookback % DAY == 0 else render.timespan(lookback)
    yield Metric("windows_update_failures", len(failures))
    if not failures:
        text = f"No failed update installations in the last {window}"
        if hidden := _hidden_text(resolved, not_pending):
            text += f" ({hidden})"
        yield Result(state=State.OK, summary=text)
        if history_error := section.meta.get("history_error"):
            yield Result(
                state=State.UNKNOWN, summary=f"Reading update history failed: {history_error}"
            )
        yield from _skipped_history(section)
        return

    labels = sorted({(", ".join(e.kb) if e.kb else e.title[:60]) for e in failures})
    yield Result(
        state=fail_state,
        summary=f"{len(failures)} failed installation{'s' if len(failures) != 1 else ''} "
        f"in the last {window}: {', '.join(labels)}",
    )
    if hidden := _hidden_text(resolved, not_pending):
        yield Result(state=State.OK, notice=f"Ignored: {hidden}")
    yield from _skipped_history(section)
    for e in sorted(failures, key=lambda x: x.date, reverse=True):
        yield Result(
            state=State.OK,
            notice=f"{render.datetime(e.date)}: {e.title} - {e.result} ({hresult_text(e.hresult)})",
        )


def _skipped_history(section: Section) -> CheckResult:
    if skipped := section.meta.get("skipped_history"):
        yield Result(
            state=State.OK,
            notice=(
                f"{skipped} history entr{'ies' if skipped != 1 else 'y'} "
                "could not be read (skipped)"
            ),
        )


check_plugin_windows_update_tracker_failures = CheckPlugin(
    name="windows_update_tracker_failures",
    service_name="Windows Update failures",
    sections=["windows_update_tracker"],
    discovery_function=discover_windows_update_tracker_failures,
    check_function=check_windows_update_tracker_failures,
    check_ruleset_name="windows_update_tracker_failures",
    check_default_parameters={
        "state": 1,
        "lookback": 30 * DAY,
        "ignore_if_succeeded_later": True,
        "ignore_if_not_pending": True,
    },
)
