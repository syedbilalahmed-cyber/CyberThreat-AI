"""Account-isolated MongoDB storage and real-time analytics for user scans & reports."""
from collections import Counter
from datetime import datetime, timedelta, timezone
import logging
from typing import Any, Dict, List, Optional
from bson import ObjectId
from bson.errors import InvalidId

from app.db.mongodb import get_scans_collection

logger = logging.getLogger("cyberthreat.services.scan_store")


def _compute_metrics_from_raw(raw_result: Dict[str, Any]) -> Dict[str, Any]:
    """Derive risk_score, confidence, and verdict consistently from raw backend scan data."""
    ml = raw_result.get("ml_prediction")
    verdict = raw_result.get("verdict") or "Unknown"

    if ml and ml.get("phishing_probability") is not None:
        is_phishing = ml.get("prediction") == "phishing"
        phish_prob = float(ml.get("phishing_probability") or 0.0)
        legit_prob = float(ml.get("legitimate_probability") or (1.0 - phish_prob))
        risk_score = int(round(phish_prob * 100))
        confidence = int(round((phish_prob if is_phishing else legit_prob) * 100))
    else:
        if verdict == "Malicious":
            risk_score = 95
        elif verdict == "Suspicious":
            risk_score = 60
        elif verdict == "Clean":
            risk_score = 5
        else:
            risk_score = 50
        confidence = 90

    return {
        "verdict": verdict,
        "risk_score": max(0, min(100, risk_score)),
        "confidence": max(0, min(100, confidence)),
    }


def _parse_scanned_at(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str) and value.strip():
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def _format_relative_time(dt: datetime) -> str:
    now = datetime.now(timezone.utc)
    diff_sec = max(0, int((now - dt).total_seconds()))
    if diff_sec < 60:
        return "Just now"
    if diff_sec < 3600:
        mins = diff_sec // 60
        return f"{mins} min ago"
    if diff_sec < 86400:
        hrs = diff_sec // 3600
        return f"{hrs} hr ago"
    days = diff_sec // 86400
    return f"{days}d ago"


def _normalize_target_type(raw_type: Optional[str]) -> str:
    t = (raw_type or "URL").strip().upper()
    mapping = {
        "URL": "URL",
        "IP": "IP",
        "DOMAIN": "Domain",
        "FILE": "File",
        "HASH": "Hash",
    }
    return mapping.get(t, "URL")


def serialize_scan(doc: Dict[str, Any], *, include_raw: bool = True) -> Dict[str, Any]:
    """Serialize a MongoDB scan document for API responses without exposing internal owner_id."""
    created_at = doc.get("created_at")
    if isinstance(created_at, datetime):
        created_iso = created_at.isoformat()
    else:
        created_iso = str(doc.get("scanned_at") or datetime.now(timezone.utc).isoformat())

    payload: Dict[str, Any] = {
        "id": str(doc["_id"]),
        "target": doc.get("target", ""),
        "target_type": doc.get("target_type", "URL"),
        "type": _normalize_target_type(doc.get("target_type")),
        "verdict": doc.get("verdict", "Unknown"),
        "risk_score": int(doc.get("risk_score", 0)),
        "confidence": int(doc.get("confidence", 0)),
        "engine": doc.get("engine", "CyberThreat AI"),
        "scanned_at": doc.get("scanned_at") or created_iso,
        "created_at": created_iso,
        "report_id": f"RPT-{str(doc['_id'])[-6:].upper()}",
        "provider_used": doc.get("provider_used"),
        "provider_status": doc.get("provider_status"),
        "has_virustotal": bool((doc.get("raw_result") or {}).get("virustotal", {}) and (doc.get("raw_result") or {}).get("virustotal", {}).get("available")),
    }
    if include_raw:
        payload["raw_result"] = doc.get("raw_result")
    return payload


def save_user_scan(owner_id: str, raw_result: Dict[str, Any]) -> str:
    """Persist a completed scan strictly scoped to the authenticated user's owner_id."""
    scans = get_scans_collection()
    metrics = _compute_metrics_from_raw(raw_result)
    created_at = _parse_scanned_at(raw_result.get("scanned_at"))

    doc: Dict[str, Any] = {
        "owner_id": str(owner_id),
        "target": str(raw_result.get("target", "")),
        "target_type": str(raw_result.get("target_type", "URL")).upper(),
        "verdict": metrics["verdict"],
        "risk_score": metrics["risk_score"],
        "confidence": metrics["confidence"],
        "engine": str(raw_result.get("engine", "CyberThreat AI")),
        "provider_used": raw_result.get("provider_used"),
        "provider_status": raw_result.get("provider_status"),
        "scanned_at": raw_result.get("scanned_at") or created_at.isoformat(),
        "created_at": created_at,
        "raw_result": raw_result,
    }

    inserted = scans.insert_one(doc)
    scan_id = str(inserted.inserted_id)
    logger.info("Saved scan id=%s for owner_id=%s type=%s", scan_id, owner_id, doc["target_type"])
    return scan_id


def list_user_scans(
    owner_id: str,
    *,
    target_type: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = 100,
    include_raw: bool = True,
) -> List[Dict[str, Any]]:
    """List scans belonging strictly to owner_id."""
    scans = get_scans_collection()
    query: Dict[str, Any] = {"owner_id": str(owner_id)}

    if target_type and target_type.strip().upper() != "ALL":
        query["target_type"] = target_type.strip().upper()

    if search and search.strip():
        import re
        query["target"] = {"$regex": re.escape(search.strip()), "$options": "i"}

    projection = None if include_raw else {"raw_result": 0}
    cursor = scans.find(query, projection).sort("created_at", -1).limit(max(1, min(limit, 500)))
    return [serialize_scan(doc, include_raw=include_raw) for doc in cursor]


def get_user_scan_by_id(owner_id: str, scan_id: str) -> Optional[Dict[str, Any]]:
    """Fetch a single scan strictly enforcing ownership."""
    try:
        oid = ObjectId(scan_id)
    except (InvalidId, TypeError):
        return None

    scans = get_scans_collection()
    doc = scans.find_one({"_id": oid, "owner_id": str(owner_id)})
    if not doc:
        return None
    return serialize_scan(doc, include_raw=True)


def delete_user_scan(owner_id: str, scan_id: str) -> bool:
    """Delete a single scan only if it belongs to owner_id."""
    try:
        oid = ObjectId(scan_id)
    except (InvalidId, TypeError):
        return False

    scans = get_scans_collection()
    result = scans.delete_one({"_id": oid, "owner_id": str(owner_id)})
    return result.deleted_count > 0


def clear_user_scans(owner_id: str) -> int:
    """Delete ALL scans belonging strictly to owner_id (never touches other users)."""
    scans = get_scans_collection()
    result = scans.delete_many({"owner_id": str(owner_id)})
    return int(result.deleted_count)


def get_user_dashboard_stats(owner_id: str) -> Dict[str, Any]:
    """Compute real-time dashboard analytics exclusively from owner_id's MongoDB scans."""
    scans = get_scans_collection()
    docs = list(scans.find({"owner_id": str(owner_id)}).sort("created_at", -1).limit(1000))

    total = len(docs)
    malicious = 0
    suspicious = 0
    clean = 0
    unknown = 0
    high_risk = 0
    type_counts: Counter = Counter()

    now = datetime.now(timezone.utc)
    today_date = now.date()
    day_buckets: Dict[str, Dict[str, Any]] = {}
    for offset in range(6, -1, -1):
        d = today_date - timedelta(days=offset)
        key = d.isoformat()
        day_buckets[key] = {
            "date": key,
            "name": d.strftime("%a"),
            "scans": 0,
            "threats": 0,
        }

    scans_today = 0
    scans_last_7_days = 0

    for doc in docs:
        verdict = doc.get("verdict", "Unknown")
        risk = int(doc.get("risk_score", 0))
        t_type = _normalize_target_type(doc.get("target_type"))
        type_counts[t_type] += 1

        if verdict == "Malicious":
            malicious += 1
        elif verdict == "Suspicious":
            suspicious += 1
        elif verdict == "Clean":
            clean += 1
        else:
            unknown += 1

        if risk >= 70:
            high_risk += 1

        created_at = _parse_scanned_at(doc.get("created_at") or doc.get("scanned_at"))
        created_date = created_at.date()
        if created_date == today_date:
            scans_today += 1
        key = created_date.isoformat()
        if key in day_buckets:
            scans_last_7_days += 1
            day_buckets[key]["scans"] += 1
            if verdict in ("Malicious", "Suspicious"):
                day_buckets[key]["threats"] += 1

    if total == 0:
        security_score = None
        security_status = "No scans yet"
    else:
        penalty = ((malicious * 1.0) + (suspicious * 0.5)) / total
        security_score = max(0, min(100, int(round(100 - (penalty * 100)))))
        if security_score >= 85:
            security_status = "Strong posture"
        elif security_score >= 65:
            security_status = "Moderate risk"
        else:
            security_status = "Action required"

    threat_types = [
        {
            "name": name,
            "count": count,
            "value": int(round((count / total) * 100)) if total > 0 else 0,
        }
        for name, count in type_counts.most_common(5)
    ]

    recent_scans = [serialize_scan(doc, include_raw=True) for doc in docs[:5]]

    alerts: List[Dict[str, Any]] = []
    for doc in docs:
        verdict = doc.get("verdict", "Unknown")
        if verdict in ("Malicious", "Suspicious"):
            created_at = _parse_scanned_at(doc.get("created_at") or doc.get("scanned_at"))
            alerts.append(
                {
                    "id": str(doc["_id"]),
                    "severity": "Critical" if verdict == "Malicious" else "High",
                    "title": f"{verdict} {doc.get('target_type', 'TARGET')} detected",
                    "target": doc.get("target", ""),
                    "time": _format_relative_time(created_at),
                    "detail": f"Risk score {doc.get('risk_score', 0)}/100 via {doc.get('engine', 'CyberThreat AI')}.",
                }
            )
            if len(alerts) >= 4:
                break

    if total == 0:
        ai_insight = {
            "headline": "Start your first threat investigation.",
            "detail": "Run a live URL, Domain, IP, File, or Hash scan to populate real-time analytics and AI insights for your account.",
        }
    elif malicious > 0:
        top_threat = next((d for d in docs if d.get("verdict") == "Malicious"), docs[0])
        ai_insight = {
            "headline": f"{malicious} malicious indicator{'s' if malicious != 1 else ''} detected in your workspace.",
            "detail": f"Most recent flagged target: {top_threat.get('target', '')} (risk {top_threat.get('risk_score', 0)}/100). Review evidence and block confirmed threats.",
        }
    elif suspicious > 0:
        ai_insight = {
            "headline": f"{suspicious} suspicious indicator{'s' if suspicious != 1 else ''} warrant review.",
            "detail": "Inspect VirusTotal vendor signals, RDAP registration age, and TLS certificates inside Analysis.",
        }
    else:
        ai_insight = {
            "headline": "All scanned indicators look clear so far.",
            "detail": f"Across {total} real scan{'s' if total != 1 else ''}, no malicious or suspicious indicators have been flagged.",
        }

    return {
        "total_scans": total,
        "malicious_count": malicious,
        "suspicious_count": suspicious,
        "clean_count": clean,
        "unknown_count": unknown,
        "high_risk_count": high_risk,
        "scans_today": scans_today,
        "scans_last_7_days": scans_last_7_days,
        "security_score": security_score,
        "security_status": security_status,
        "activity_data": list(day_buckets.values()),
        "threat_types": threat_types,
        "recent_scans": recent_scans,
        "alerts": alerts,
        "ai_insight": ai_insight,
    }


def get_user_reports(owner_id: str) -> List[Dict[str, Any]]:
    """Build real-time investigation report list strictly from owner_id's saved scans."""
    scans = list_user_scans(owner_id, limit=200, include_raw=True)
    reports: List[Dict[str, Any]] = []
    for scan in scans:
        dt = _parse_scanned_at(scan.get("scanned_at") or scan.get("created_at"))
        reports.append(
            {
                "id": scan["report_id"],
                "scan_id": scan["id"],
                "type": f"{scan['type']} Threat Report",
                "target": scan["target"],
                "target_type": scan["type"],
                "verdict": scan["verdict"],
                "risk": scan["risk_score"],
                "date": dt.strftime("%b %d, %Y · %I:%M %p"),
                "status": "Ready",
                "raw_result": scan.get("raw_result"),
            }
        )
    return reports

