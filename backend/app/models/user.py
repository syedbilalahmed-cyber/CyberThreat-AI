"""MongoDB User document model helpers and safe serializers."""
from datetime import datetime, timezone
from typing import Any, Dict


def compute_initials(full_name: str) -> str:
    """Derive 1-2 uppercase initials from a user's full name."""
    parts = [part for part in full_name.strip().split() if part]
    if not parts:
        return "CT"
    if len(parts) == 1:
        return parts[0][:2].upper()
    return f"{parts[0][0]}{parts[-1][0]}".upper()


def build_user_document(
    *,
    full_name: str,
    email: str,
    password_hash: str,
    organization: str = "CyberThreat Workspace",
    role: str = "analyst",
) -> Dict[str, Any]:
    """Construct a normalized MongoDB user document for insertion."""
    now = datetime.now(timezone.utc)
    clean_name = " ".join(full_name.strip().split())
    clean_email = email.strip().lower()
    clean_org = organization.strip() or "CyberThreat Workspace"
    return {
        "full_name": clean_name,
        "email": clean_email,
        "password_hash": password_hash,
        "initials": compute_initials(clean_name),
        "organization": clean_org,
        "role": role,
        "created_at": now,
        "updated_at": now,
        "last_login_at": now,
    }


def serialize_user(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Serialize a MongoDB user document into a safe public response dict.

    Never exposes `password_hash` or internal credentials.
    """
    created_at = doc.get("created_at")
    last_login_at = doc.get("last_login_at")
    full_name = str(doc.get("full_name", "")).strip()

    return {
        "id": str(doc["_id"]),
        "full_name": full_name,
        "email": str(doc.get("email", "")).strip().lower(),
        "initials": doc.get("initials") or compute_initials(full_name),
        "organization": doc.get("organization") or "CyberThreat Workspace",
        "role": doc.get("role") or "analyst",
        "created_at": created_at.isoformat() if isinstance(created_at, datetime) else created_at,
        "last_login_at": (
            last_login_at.isoformat() if isinstance(last_login_at, datetime) else last_login_at
        ),
    }

