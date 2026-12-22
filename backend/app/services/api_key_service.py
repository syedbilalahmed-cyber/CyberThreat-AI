"""Account-isolated API key generation, hashing, lookup, and revocation backed by MongoDB."""
from datetime import datetime, timezone
import hashlib
import logging
import secrets
from typing import Any, Dict, List, Optional
from bson import ObjectId
from bson.errors import InvalidId
from pymongo.errors import DuplicateKeyError

from app.db.mongodb import get_api_keys_collection

logger = logging.getLogger("cyberthreat.services.api_keys")

API_KEY_PREFIX = "ctai_"


def hash_api_key(raw_key: str) -> str:
    """Compute a deterministic SHA-256 hash of the raw API key for secure DB storage."""
    return hashlib.sha256(raw_key.strip().encode("utf-8")).hexdigest()


def generate_raw_api_key() -> str:
    """Generate a cryptographically secure user API key with recognizable prefix."""
    return f"{API_KEY_PREFIX}{secrets.token_urlsafe(32)}"


def serialize_api_key(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Serialize an API key document safely (NEVER includes key_hash or raw secret)."""
    created_at = doc.get("created_at")
    last_used_at = doc.get("last_used_at")
    return {
        "id": str(doc["_id"]),
        "name": doc.get("name", "API Key"),
        "key_prefix": doc.get("key_prefix", f"{API_KEY_PREFIX}****"),
        "is_active": bool(doc.get("is_active", True)),
        "created_at": created_at.isoformat() if isinstance(created_at, datetime) else created_at,
        "last_used_at": last_used_at.isoformat() if isinstance(last_used_at, datetime) else last_used_at,
    }


def create_user_api_key(owner_id: str, name: str) -> Dict[str, Any]:
    """Create a new API key owned by owner_id and return metadata + raw key ONCE."""
    col = get_api_keys_collection()
    clean_name = " ".join(name.strip().split()) or "API Key"
    now = datetime.now(timezone.utc)

    for _ in range(3):
        raw_key = generate_raw_api_key()
        key_hash = hash_api_key(raw_key)
        doc = {
            "owner_id": str(owner_id),
            "name": clean_name[:60],
            "key_prefix": f"{raw_key[:13]}…{raw_key[-4:]}",
            "key_hash": key_hash,
            "is_active": True,
            "created_at": now,
            "last_used_at": None,
        }
        try:
            inserted = col.insert_one(doc)
            doc["_id"] = inserted.inserted_id
            logger.info("Created API key id=%s for owner_id=%s", doc["_id"], owner_id)
            return {
                **serialize_api_key(doc),
                "api_key": raw_key,  # Returned ONLY once at creation time
            }
        except DuplicateKeyError:
            continue

    raise RuntimeError("Unable to generate a unique API key. Please try again.")


def list_user_api_keys(owner_id: str) -> List[Dict[str, Any]]:
    """List all active/existing API keys belonging strictly to owner_id."""
    col = get_api_keys_collection()
    cursor = col.find({"owner_id": str(owner_id), "is_active": True}).sort("created_at", -1)
    return [serialize_api_key(doc) for doc in cursor]


def revoke_user_api_key(owner_id: str, key_id: str) -> bool:
    """Revoke/delete an API key only if owned by owner_id."""
    try:
        oid = ObjectId(key_id)
    except (InvalidId, TypeError):
        return False

    col = get_api_keys_collection()
    result = col.delete_one({"_id": oid, "owner_id": str(owner_id)})
    return result.deleted_count > 0


def delete_all_user_api_keys(owner_id: str) -> int:
    """Delete all API keys owned by owner_id (used during account deletion)."""
    col = get_api_keys_collection()
    result = col.delete_many({"owner_id": str(owner_id)})
    return int(result.deleted_count)


def lookup_api_key_owner(raw_key: str) -> Optional[str]:
    """Validate an incoming API key against MongoDB and return owner_id if active."""
    cleaned = raw_key.strip()
    if not cleaned.startswith(API_KEY_PREFIX) or len(cleaned) < 20:
        return None

    col = get_api_keys_collection()
    key_hash = hash_api_key(cleaned)
    doc = col.find_one({"key_hash": key_hash, "is_active": True})
    if not doc:
        return None

    col.update_one(
        {"_id": doc["_id"]},
        {"$set": {"last_used_at": datetime.now(timezone.utc)}},
    )
    return str(doc["owner_id"])

