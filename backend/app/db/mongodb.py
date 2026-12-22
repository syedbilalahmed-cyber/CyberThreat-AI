"""MongoDB database connectivity and index management."""
import logging
from typing import Optional
from fastapi import status
from pymongo import ASCENDING, DESCENDING, MongoClient
from pymongo.collection import Collection
from pymongo.database import Database
from pymongo.errors import ConnectionFailure, PyMongoError, ServerSelectionTimeoutError

from app.core.config import settings
from app.core.errors import AppException

logger = logging.getLogger("cyberthreat.db.mongodb")

_client: Optional[MongoClient] = None
_indexes_ready: bool = False


def get_mongo_client() -> MongoClient:
    """Return a lazily initialized MongoClient singleton."""
    global _client
    if not settings.is_mongodb_configured:
        raise AppException(
            message=(
                "MongoDB is not configured. Please set a valid MONGODB_URI in "
                "backend/.env and restart the server."
            ),
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            error_code="DATABASE_NOT_CONFIGURED",
        )

    if _client is None:
        try:
            _client = MongoClient(
                settings.MONGODB_URI,
                serverSelectionTimeoutMS=5000,
                connectTimeoutMS=5000,
                socketTimeoutMS=10000,
            )
            logger.info("MongoDB client initialized for database '%s'.", settings.MONGODB_DB_NAME)
        except PyMongoError as exc:
            logger.error("Failed to initialize MongoDB client: %s", type(exc).__name__)
            raise AppException(
                message="Unable to connect to MongoDB. Please verify your MONGODB_URI in backend/.env.",
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                error_code="DATABASE_UNAVAILABLE",
            ) from exc

    return _client


def get_database() -> Database:
    """Return the configured MongoDB database instance."""
    client = get_mongo_client()
    return client[settings.MONGODB_DB_NAME]


def ensure_indexes() -> None:
    """Ensure required unique and query indexes exist on MongoDB collections."""
    global _indexes_ready
    if _indexes_ready:
        return

    db = get_database()
    try:
        db.users.create_index(
            [("email", ASCENDING)],
            unique=True,
            name="uniq_users_email",
        )
        db.scans.create_index(
            [("owner_id", ASCENDING), ("created_at", DESCENDING)],
            name="idx_scans_owner_created",
        )
        db.scans.create_index(
            [("owner_id", ASCENDING), ("target_type", ASCENDING)],
            name="idx_scans_owner_type",
        )
        db.api_keys.create_index(
            [("key_hash", ASCENDING)],
            unique=True,
            name="uniq_api_keys_hash",
        )
        db.api_keys.create_index(
            [("owner_id", ASCENDING), ("created_at", DESCENDING)],
            name="idx_api_keys_owner_created",
        )
        _indexes_ready = True
        logger.info("MongoDB indexes ensured on users, scans, and api_keys collections.")
    except (ConnectionFailure, ServerSelectionTimeoutError) as exc:
        err_text = str(exc)
        logger.error("MongoDB unreachable while creating indexes: %s", type(exc).__name__)
        if "TLSV1_ALERT_INTERNAL_ERROR" in err_text or "SSL handshake failed" in err_text:
            detail_msg = (
                "MongoDB Atlas rejected the TLS connection. Your current public IP address "
                "is likely not allowed in MongoDB Atlas → Network Access. Add your current IP "
                "(or 0.0.0.0/0 for development) and try again."
            )
        else:
            detail_msg = (
                "Cannot reach MongoDB server. Make sure MongoDB is running or check "
                "your MONGODB_URI and network access list."
            )
        raise AppException(
            message=detail_msg,
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            error_code="DATABASE_UNAVAILABLE",
        ) from exc
    except PyMongoError as exc:
        logger.error("MongoDB error while creating indexes: %s", type(exc).__name__)
        raise AppException(
            message="Database error while preparing authentication indexes.",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            error_code="DATABASE_ERROR",
        ) from exc


def get_users_collection() -> Collection:
    """Return the MongoDB `users` collection with unique email index ensured."""
    ensure_indexes()
    return get_database()["users"]


def get_scans_collection() -> Collection:
    """Return the MongoDB `scans` collection with owner isolation indexes ensured."""
    ensure_indexes()
    return get_database()["scans"]


def get_api_keys_collection() -> Collection:
    """Return the MongoDB `api_keys` collection with unique hash index ensured."""
    ensure_indexes()
    return get_database()["api_keys"]


def check_db_connection() -> dict:
    """Return non-sensitive MongoDB configuration and connectivity status."""
    if not settings.is_mongodb_configured:
        return {
            "configured": False,
            "connected": False,
            "message": "MONGODB_URI is not configured in backend/.env.",
        }

    try:
        client = get_mongo_client()
        client.admin.command("ping")
        ensure_indexes()
        return {
            "configured": True,
            "connected": True,
            "message": "MongoDB connected successfully.",
        }
    except AppException as exc:
        return {
            "configured": True,
            "connected": False,
            "message": exc.message,
        }
    except (ConnectionFailure, ServerSelectionTimeoutError):
        return {
            "configured": True,
            "connected": False,
            "message": "MongoDB server is unreachable. Verify MONGODB_URI and ensure MongoDB is running.",
        }
    except PyMongoError as exc:
        logger.warning("MongoDB ping failed: %s", type(exc).__name__)
        return {
            "configured": True,
            "connected": False,
            "message": "MongoDB authentication or connection failed.",
        }


def close_db_connection() -> None:
    """Close the active MongoDB client cleanly during shutdown."""
    global _client, _indexes_ready
    if _client is not None:
        _client.close()
        _client = None
        _indexes_ready = False
        logger.info("MongoDB client connection closed.")

