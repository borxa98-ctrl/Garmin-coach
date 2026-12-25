import datetime
import math
from collections import Counter, defaultdict

PROMPT_MAX_WORDS = 180
DEFAULT_SLEEP_TARGET_H = 8.0
STEADY_PACE_CV = 0.2
EXCLUDED_LAP_KINDS = {"warmup", "cooldown", "rest", "recovery"}
FATIGUE_FEELS = {"fatiga", "piernas cargadas", "molestias"}
HIGH_ZONES_MIN = 10.0
RECOVERY_SEARCH_DAYS = 5
HRV_RECOVERED_RATIO = 0.97

RULES = {
    "verde": "puede asumir calidad moderada-alta; sube el volumen como máximo un 10 % semanal y deja 48 h entre sesiones intensas.",
    "ambar": "una sola sesión de calidad esta semana, volumen un 10-20 % menor, sin dobles días duros y prioriza el sueño.",
    "rojo": "sin series ni Z4-Z5; solo descanso o rodaje Z1-Z2 de menos de 40 min; reevalúa en 48 h antes de volver a cargar.",
    "sin_datos": "historial insuficiente: prescribe con prudencia, progresión máxima del 10 % y pregunta por sensaciones antes de exigir.",
}
STATE_LABELS = {"verde": "recuperado", "ambar": "asimilación parcial", "rojo": "fatiga acumulada", "sin_datos": "sin datos suficientes"}
HIDDEN_RULE = "Aunque la VFC y el sueño parezcan normales, limita impacto, cuestas y ritmos rápidos; prioriza técnica, fuerza ligera y movilidad."


def _num(v):
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    return float(v) if math.isfinite(v) else None


def _mean(values):
    vals = [v for v in values if v is not None]
    return sum(vals) / len(vals) if vals else None


def _median(values):
    vals = sorted(v for v in values if v is not None)
    if not vals:
        return None
    mid = len(vals) // 2
    return vals[mid] if len(vals) % 2 else (vals[mid - 1] + vals[mid]) / 2


def _clamp(v, lo=0.0, hi=100.0):
    return max(lo, min(hi, v))


def _day(value):
    if isinstance(value, datetime.datetime):
        return value.date()
    if isinstance(value, datetime.date):
        return value
    try:
        return datetime.date.fromisoformat(str(value)[:10])
    except (TypeError, ValueError):
        return None


def _dicts(items):
    return [x for x in (items if isinstance(items, (list, tuple)) else []) if isinstance(x, dict)]


def _normalize_daily(metrics_history):
    seen, out = set(), []
    for r in _dicts(metrics_history):
        d = _day(r.get("date") or r.get("fecha"))
        if d is None or d in seen:
            continue
        seen.add(d)
        out.append({
            "date": d,
            "hrv": _num(r.get("hrv")),
            "sleep_hours": _num(r.get("sleep_hours")),
            "sleep_score": _num(r.get("sleep_score")),
            "resting_hr": _num(r.get("resting_hr")),
            "body_battery": _num(r.get("body_battery")),
            "activities": _dicts(r.get("activities")),
        })
    out.sort(key=lambda r: r["date"], reverse=True)
    return out


def _window(rows, key, ref, days, offset=0):
    lo = ref - datetime.timedelta(days=days + offset - 1)
    hi = ref - datetime.timedelta(days=offset)
    return [r[key] for r in rows if r[key] is not None and lo <= r["date"] <= hi]


def _value_on(rows, key, day):
    for r in rows:
        if r["date"] == day:
            return r[key]
    return None


def _normalize_activity(a):
    summary = a.get("summary") if isinstance(a.get("summary"), dict) else {}
    day = _day(a.get("start_time") or a.get("date") or summary.get("date"))
    if day is None:
        return None
    laps = a.get("laps") if isinstance(a.get("laps"), list) else summary.get("laps")
    zones = a.get("zones") if isinstance(a.get("zones"), list) else (a.get("zones_min") if isinstance(a.get("zones_min"), list) else summary.get("zones_min"))

    def field(*names):
        for n in names:
            v = _num(a.get(n))
            if v is None:
                v = _num(summary.get(n))
            if v is not None:
                return v
        return None

    aid = a.get("activity_id") if a.get("activity_id") is not None else (summary.get("activity_id") if summary.get("activity_id") is not None else a.get("id"))
    return {
        "id": str(aid) if aid is not None else None,
        "date": day,
        "type": str(a.get("type") or summary.get("type") or "").lower() or "otro",
        "duration": field("duration_min"),
        "avg_hr": field("avg_hr"),
        "load": field("load"),
        "te_aerobic": field("te_aerobic"),
        "te_anaerobic": field("te_anaerobic"),
        "laps": _dicts(laps),
        "zones": [z for z in (_num(x) for x in zones) if z is not None] if isinstance(zones, list) else [],
    }


def _merge_activities(activities, daily):
    merged, seen = [], set()
    for raw in _dicts(activities) + [a for r in daily for a in r["activities"]]:
        act = _normalize_activity(raw)
        if act is None:
            continue
        key = ("id", act["id"]) if act["id"] else ("k", act["date"], round(act["duration"] or 0), act["type"])
        if key in seen:
            continue
        seen.add(key)
        merged.append(act)
    merged.sort(key=lambda a: a["date"], reverse=True)
    return merged


def _recovery(rows, ref, sleep_target):
    parts, signals = [], {}
    h7, h30 = _window(rows, "hrv", ref, 7), _window(rows, "hrv", ref, 30)
    if len(h7) >= 3 and len(h30) >= 10 and _mean(h30):
        ratio = _mean(h7) / _mean(h30)
        signals["hrv_ratio"] = round(ratio, 3)
        parts.append((_clamp((ratio - 0.75) / 0.27 * 100), 0.35))
    nights = [r for r in rows if r["date"] >= ref - datetime.timedelta(days=3)]
    hours = _mean([r["sleep_hours"] for r in nights[:3]])
    scores = _mean([r["sleep_score"] for r in nights[:3]])
    sleep_parts = []
    if hours is not None:
        signals["sleep_hours"] = round(hours, 2)
        sleep_parts.append(_clamp((hours / sleep_target - 0.7) / 0.3 * 100))
    if scores is not None:
        signals["sleep_score"] = round(scores, 1)
        sleep_parts.append(_clamp(scores))
    if sleep_parts:
        parts.append((_mean(sleep_parts), 0.25))
    battery = _mean(_window(rows, "body_battery", ref, 3))
    if battery is not None:
        signals["body_battery"] = round(battery, 1)
        parts.append((_clamp(battery), 0.2))
    recent_hr, base_hr = _mean(_window(rows, "resting_hr", ref, 3)), _mean(_window(rows, "resting_hr", ref, 27, 3))
    if recent_hr is not None and base_hr is not None:
        delta = recent_hr - base_hr
        signals["rhr_delta"] = round(delta, 1)
        parts.append((_clamp(100 - max(0.0, delta) / 7 * 100), 0.2))
    weight = sum(w for _, w in parts)
    if not weight:
        return None, 0.0, signals
    return sum(s * w for s, w in parts) / weight, weight, signals


def _lap_efficiency(lap, use_power):
    hr = _num(lap.get("hr"))
    if not hr or hr <= 0:
        return None
    if use_power:
        power = _num(lap.get("power"))
        return power / hr if power and power > 0 else None
    pace = _num(lap.get("pace"))
    return (1000 / pace) / hr if pace and pace > 0 else None


def _lap_weight(lap):
    return _num(lap.get("time_s")) or (_num(lap.get("km")) or 0) * 360 or 1.0


def _steady_laps(laps):
    rows = [l for l in laps if str(l.get("kind") or "") not in EXCLUDED_LAP_KINDS]
    if sum(1 for l in rows if str(l.get("kind") or "") == "interval") >= 2:
        return []
    paces = [_num(l.get("pace")) for l in rows if _num(l.get("pace"))]
    if len(paces) >= 3:
        m = _mean(paces)
        sd = math.sqrt(sum((p - m) ** 2 for p in paces) / len(paces))
        if m and sd / m > STEADY_PACE_CV:
            return []
    return rows


def _weighted_mean(pairs):
    total = sum(w for _, w in pairs)
    return sum(v * w for v, w in pairs) / total if total else None


def _decoupling(laps):
    rows = _steady_laps(laps)
    if len(rows) < 4:
        return None
    use_power = sum(1 for l in rows if _num(l.get("power"))) >= 0.7 * len(rows)
    eff = [(l, _lap_efficiency(l, use_power)) for l in rows]
    eff = [(l, e) for l, e in eff if e]
    if len(eff) < 4:
        return None
    total_time = sum(_num(l.get("time_s")) or 0 for l, _ in eff)
    if total_time and total_time < 1200 or not total_time and len(eff) < 6:
        return None
    weights = [_lap_weight(l) for l, _ in eff]
    half, acc, cut = sum(weights) / 2, 0.0, len(eff)
    for i, w in enumerate(weights):
        acc += w
        if acc >= half:
            cut = i + 1
            break
    cut = min(max(cut, 1), len(eff) - 1)
    first = _weighted_mean([(e, weights[i]) for i, (_, e) in enumerate(eff[:cut])])
    second = _weighted_mean([(e, weights[cut + i]) for i, (_, e) in enumerate(eff[cut:])])
    if not first or second is None:
        return None
    return (first - second) / first * 100


def _tail_change(laps, key):
    rows = _steady_laps(laps)
    vals = [_num(l.get(key)) for l in rows]
    if len(rows) < 6 or sum(1 for v in vals if v) < 0.7 * len(rows):
        return None
    third = max(2, len(rows) // 3)
    head, tail = _mean([v for v in vals[:third] if v]), _mean([v for v in vals[-third:] if v])
    if not head or not tail:
        return None
    return (tail - head) / head * 100


RECENCY_WEIGHTS = (3, 2, 1, 1)


def _recent_weighted(values):
    pairs = [(v, RECENCY_WEIGHTS[i]) for i, v in enumerate(values[:len(RECENCY_WEIGHTS)]) if v is not None]
    return _weighted_mean(pairs) if pairs else None


def _mechanics(activities, ref):
    recs = []
    for a in activities:
        if (ref - a["date"]).days > 21 or not a["laps"]:
            continue
        dec = _decoupling(a["laps"])
        gct = _tail_change(a["laps"], "gct")
        cad = _tail_change(a["laps"], "cad")
        if dec is None and gct is None and cad is None:
            continue
        recs.append({"date": a["date"], "decoupling": dec, "gct_rise": gct, "cad_drop": -cad if cad is not None else None})
        if len(recs) >= 4:
            break
    if not recs:
        return None
    decs = [r["decoupling"] for r in recs if r["decoupling"] is not None]
    latest = decs[0] if decs else None
    earlier = _mean(decs[1:])
    return {
        "samples": len(recs),
        "decoupling": _recent_weighted(decs),
        "decoupling_trend": latest - earlier if latest is not None and earlier is not None else None,
        "gct_rise": _recent_weighted([r["gct_rise"] for r in recs]),
        "cad_drop": _recent_weighted([r["cad_drop"] for r in recs]),
    }


def _intensity(a):
    if a["load"] and a["duration"]:
        return a["load"] / a["duration"]
    return a["te_aerobic"]


def _perceived(activities, rpe_logs):
    rated = {}
    for r in _dicts(rpe_logs):
        aid, rpe = r.get("activity_id"), _num(r.get("rpe"))
        if aid is None or rpe is None or not 1 <= rpe <= 10:
            continue
        key = str(aid)
        if key not in rated or str(r.get("at") or "") > str(rated[key].get("at") or ""):
            rated[key] = {"rpe": rpe, "feel": str(r.get("feel") or "").lower(), "at": r.get("at")}
    items = [(a, _intensity(a)) for a in activities]
    scale = sorted(v for _, v in items if v)
    out = {"flags": 0, "discrepancy": None, "rated": 0}
    recent = [(a, rated[a["id"]]) for a, _ in items if a["id"] in rated][:3]
    out["rated"] = len([1 for a, _ in items if a["id"] in rated])
    out["flags"] = sum(1 for _, r in recent if r["feel"] in FATIGUE_FEELS)
    if len(scale) >= 6:
        diffs = []
        for a, r in recent:
            v = _intensity(a)
            if not v:
                continue
            rank = sum(1 for s in scale if s < v) / max(1, len(scale) - 1)
            diffs.append(r["rpe"] - (1 + 9 * _clamp(rank, 0, 1)))
        if diffs and out["rated"] >= 4:
            out["discrepancy"] = _mean(diffs)
    return out


def _is_heavy(a, median_duration):
    if len(a["zones"]) >= 5 and sum(a["zones"][3:5]) >= HIGH_ZONES_MIN:
        return True
    if (a["te_anaerobic"] or 0) >= 3.0 or (a["te_aerobic"] or 0) >= 4.0:
        return True
    return bool(median_duration and a["duration"] and a["duration"] >= 1.3 * median_duration)


def _response_memory(rows, activities):
    memory = {"events": 0, "hrv_drop_pct": None, "sleep_change_h": None, "recovery_days": None, "dominant_sports": [], "weekly_tolerated_min": None, "recent_week_min": None}
    if not activities:
        return memory
    ref = max([a["date"] for a in activities] + [r["date"] for r in rows])
    recent = [a for a in activities if (ref - a["date"]).days <= 60]
    sports = Counter(a["type"] for a in recent)
    total = sum(sports.values())
    memory["dominant_sports"] = [[s, round(n / total, 2)] for s, n in sports.most_common(2)] if total else []
    median_duration = _median([a["duration"] for a in activities]) if len(activities) >= 5 else None
    drops, sleep_changes, rec_days = [], [], []
    for a in activities:
        if not _is_heavy(a, median_duration):
            continue
        d = a["date"]
        base = _mean(_window(rows, "hrv", d - datetime.timedelta(days=1), 7))
        base_sleep = _mean(_window(rows, "sleep_hours", d - datetime.timedelta(days=1), 7))
        nxt = _mean([v for v in (_value_on(rows, "hrv", d + datetime.timedelta(days=k)) for k in (1, 2)) if v is not None])
        if base and nxt is not None and len(_window(rows, "hrv", d - datetime.timedelta(days=1), 7)) >= 3:
            drops.append((base - nxt) / base * 100)
            for k in range(1, RECOVERY_SEARCH_DAYS + 1):
                v = _value_on(rows, "hrv", d + datetime.timedelta(days=k))
                if v is not None and v >= HRV_RECOVERED_RATIO * base:
                    rec_days.append(k)
                    break
            else:
                rec_days.append(RECOVERY_SEARCH_DAYS)
        sleep_next = _value_on(rows, "sleep_hours", d + datetime.timedelta(days=1))
        if base_sleep is not None and sleep_next is not None:
            sleep_changes.append(sleep_next - base_sleep)
    memory["events"] = len(drops)
    if len(drops) >= 2:
        memory["hrv_drop_pct"] = round(_mean(drops), 1)
        memory["recovery_days"] = round(_mean(rec_days), 1)
    if len(sleep_changes) >= 2:
        memory["sleep_change_h"] = round(_mean(sleep_changes), 2)
    weekly = defaultdict(float)
    for a in activities:
        iso = a["date"].isocalendar()
        weekly[(iso[0], iso[1])] += a["duration"] or 0
    hrv_all = [r["hrv"] for r in rows if r["hrv"] is not None]
    if len(hrv_all) >= 14 and _mean(hrv_all):
        overall = _mean(hrv_all)
        tolerated, evaluated = [], 0
        for (year, week), minutes in weekly.items():
            start = datetime.date.fromisocalendar(year, week, 1) + datetime.timedelta(days=7)
            nxt = [r["hrv"] for r in rows if r["hrv"] is not None and start <= r["date"] < start + datetime.timedelta(days=7)]
            if len(nxt) >= 3:
                evaluated += 1
                if _mean(nxt) >= HRV_RECOVERED_RATIO * overall:
                    tolerated.append(minutes)
        if evaluated >= 3 and tolerated:
            memory["weekly_tolerated_min"] = round(max(tolerated))
    memory["recent_week_min"] = round(sum(a["duration"] or 0 for a in activities if (ref - a["date"]).days < 7))
    return memory


def _risk(recovery, mech, perceived):
    points, flags, evidence = 0.0, 0, False
    if mech:
        dec, gct, cad, trend = mech["decoupling"], mech["gct_rise"], mech["cad_drop"], mech["decoupling_trend"]
        if dec is not None:
            evidence = True
            points += _clamp((dec - 3) / 7, 0, 1) * 35
            if trend is not None and trend > 3:
                points += 5
            if dec >= 6:
                flags += 1
        if gct is not None:
            evidence = True
            points += _clamp(gct / 8, 0, 1) * 15
        if cad is not None:
            evidence = True
            points += _clamp(cad / 6, 0, 1) * 10
        if (gct is not None and gct >= 4) or (cad is not None and cad >= 3):
            flags += 1
    disc = perceived["discrepancy"]
    if disc is not None:
        evidence = True
        points += _clamp((disc - 1) / 3, 0, 1) * 20
        if disc >= 2:
            flags += 1
    if perceived["flags"]:
        evidence = True
        points += min(2, perceived["flags"]) * 4
        if perceived["flags"] >= 2:
            flags += 1
    mechanical = _clamp(points)
    if recovery is not None:
        points += (100 - recovery) * 0.25
    if recovery is None and not evidence:
        return None, 0.0, flags, evidence
    return int(round(_clamp(points))), mechanical, flags, evidence


def _alerts(recovery_signals, mech, perceived, memory, hidden):
    alerts = []
    ratio = recovery_signals.get("hrv_ratio")
    if ratio is not None and ratio < 0.9:
        alerts.append("VFC nocturna por debajo de su línea base")
    if recovery_signals.get("rhr_delta") is not None and recovery_signals["rhr_delta"] >= 5:
        alerts.append("pulso en reposo elevado")
    if mech and mech["decoupling"] is not None and mech["decoupling"] >= 5:
        alerts.append("deriva cardíaca en rodajes recientes: pierde eficiencia en la segunda mitad")
    if mech and ((mech["gct_rise"] or 0) >= 4 or (mech["cad_drop"] or 0) >= 3):
        alerts.append("la mecánica se degrada en los últimos parciales (más contacto con el suelo o menos cadencia)")
    if perceived["discrepancy"] is not None and perceived["discrepancy"] >= 2:
        alerts.append("percibe más esfuerzo del que indica la carga externa")
    if perceived["flags"] >= 2:
        alerts.append("reporta fatiga o molestias de forma repetida")
    tolerated, current = memory["weekly_tolerated_min"], memory["recent_week_min"]
    if tolerated and current and current > 1.15 * tolerated:
        alerts.append("el volumen semanal supera el que ha tolerado históricamente")
    if hidden:
        alerts.insert(0, "FATIGA OCULTA: recuperación aparente normal con señales mecánicas o perceptivas de sobrecarga")
    return alerts


def _memory_lines(memory):
    lines = []
    if memory["hrv_drop_pct"] is not None and memory["hrv_drop_pct"] >= 4:
        lines.append("tras sesiones duras su VFC cae de media un " + str(int(round(memory["hrv_drop_pct"]))) + " %")
    if memory["recovery_days"] is not None:
        lines.append("suele necesitar unos " + str(int(round(memory["recovery_days"]))) + " días para recuperarse de cargas altas")
    if memory["sleep_change_h"] is not None and memory["sleep_change_h"] <= -0.4:
        lines.append("duerme peor tras esfuerzos altos")
    if memory["dominant_sports"]:
        lines.append("deporte dominante: " + memory["dominant_sports"][0][0])
    return lines[:3]


def _trim_words(text, limit):
    words = text.split()
    return text if len(words) <= limit else " ".join(words[:limit]).rstrip(",;:") + "."


def _prompt_block(state, assimilation, risk, confidence, alerts, memory_lines, hidden):
    head = "GEMELO FISIOLÓGICO (uso interno: no cites cifras, índices ni fórmulas)."
    if state == "sin_datos":
        return _trim_words(head + " Estado: " + STATE_LABELS[state] + ". Reglas: " + RULES[state], PROMPT_MAX_WORDS)
    lines = [head, "Estado: " + STATE_LABELS[state] + " · asimilación " + str(assimilation) + "/100 · riesgo neuromuscular " + str(risk) + "/100 · confianza " + confidence + "."]
    if alerts:
        lines.append("Alertas: " + "; ".join(alerts[:3]) + ".")
    if memory_lines:
        lines.append("Respuesta individual: " + "; ".join(memory_lines) + ".")
    rules = "Reglas: " + RULES[state]
    if hidden:
        rules += " " + HIDDEN_RULE
    lines.append(rules)
    while len(" ".join(lines).split()) > PROMPT_MAX_WORDS and len(lines) > 3:
        lines.pop(-2)
    return _trim_words("\n".join(lines), PROMPT_MAX_WORDS)


def _empty_result():
    return {
        "state": "sin_datos",
        "assimilation_index": None,
        "neuromuscular_risk": None,
        "confidence": "baja",
        "hidden_fatigue": False,
        "alerts": [],
        "signals": {},
        "memory": {"events": 0, "hrv_drop_pct": None, "sleep_change_h": None, "recovery_days": None, "dominant_sports": [], "weekly_tolerated_min": None, "recent_week_min": None},
        "prompt_block": _prompt_block("sin_datos", None, None, "baja", [], [], False),
    }


def _sleep_target(profile):
    prefs = profile.get("preferences") if isinstance(profile, dict) and isinstance(profile.get("preferences"), dict) else {}
    target = _num(prefs.get("sueno_objetivo_h"))
    return target if target and 5 <= target <= 11 else DEFAULT_SLEEP_TARGET_H


def _compute(metrics_history, activities, rpe_logs, profile):
    rows = _normalize_daily(metrics_history)
    acts = _merge_activities(activities, rows)
    if not rows and not acts:
        return _empty_result()
    ref = max([r["date"] for r in rows] + [a["date"] for a in acts])
    recovery, coverage, signals = _recovery(rows, ref, _sleep_target(profile))
    mech = _mechanics(acts, ref)
    perceived = _perceived(acts, rpe_logs)
    risk, mechanical, flags, evidence = _risk(recovery, mech, perceived)
    if recovery is None and risk is None:
        result = _empty_result()
        result["memory"] = _response_memory(rows, acts)
        return result
    if recovery is None:
        assimilation = 100 - mechanical
    elif not evidence:
        assimilation = recovery
    else:
        assimilation = 0.6 * recovery + 0.4 * (100 - mechanical)
    assimilation = int(round(_clamp(assimilation)))
    disc = perceived["discrepancy"]
    hidden = (recovery is None or recovery >= 60) and (flags >= 2 or (mech is not None and (mech["decoupling"] or 0) >= 8) or (disc is not None and disc >= 3))
    if assimilation < 50 or risk >= 60 or (recovery is not None and recovery < 35):
        state = "rojo"
    elif assimilation < 70 or risk >= 35 or hidden:
        state = "ambar"
    else:
        state = "verde"
    mech_cov = 0.4 if evidence else 0.0
    score = coverage * 0.6 + mech_cov
    confidence = "alta" if score >= 0.75 else "media" if score >= 0.4 else "baja"
    memory = _response_memory(rows, acts)
    alerts = _alerts(signals, mech, perceived, memory, hidden)
    all_signals = dict(signals)
    if mech:
        all_signals.update({
            "decoupling_pct": None if mech["decoupling"] is None else round(mech["decoupling"], 1),
            "gct_rise_pct": None if mech["gct_rise"] is None else round(mech["gct_rise"], 1),
            "cadence_drop_pct": None if mech["cad_drop"] is None else round(mech["cad_drop"], 1),
        })
    if disc is not None:
        all_signals["rpe_discrepancy"] = round(disc, 1)
    return {
        "state": state,
        "assimilation_index": assimilation,
        "neuromuscular_risk": risk,
        "confidence": confidence,
        "hidden_fatigue": bool(hidden),
        "alerts": alerts,
        "signals": all_signals,
        "memory": memory,
        "prompt_block": _prompt_block(state, assimilation, risk, confidence, alerts, _memory_lines(memory), hidden),
    }


def build_athlete_twin_context(metrics_history, activities, rpe_logs, profile):
    try:
        return _compute(metrics_history, activities, rpe_logs, profile)
    except Exception:
        return _empty_result()
