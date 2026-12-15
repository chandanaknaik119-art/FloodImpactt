
import os
import sys
import getpass
from datetime import datetime, timezone

import psycopg2
from psycopg2.extras import Json, RealDictCursor
from flask import Flask, request, jsonify
from flask_cors import CORS
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
allowed_origins = [item.strip() for item in os.environ.get("FLOODIMPACT_ALLOWED_ORIGINS", "*").split(",") if item.strip()]
CORS(app, resources={r"/api/*": {"origins": allowed_origins}}, allow_headers=["Content-Type", "Authorization"])

DB_CONFIG = {
    "host": os.environ.get("FLOODIMPACT_DB_HOST", "localhost"),
    "port": int(os.environ.get("FLOODIMPACT_DB_PORT", "5432")),
    "database": os.environ.get("FLOODIMPACT_DB_NAME", "floodimpact"),
    "user": os.environ.get("FLOODIMPACT_DB_USER", "postgres"),
    "password": os.environ.get("FLOODIMPACT_DB_PASSWORD", "")
}
SECRET_KEY = os.environ.get("FLOODIMPACT_SECRET_KEY", "")
if not SECRET_KEY:
    SECRET_KEY = "development-only-change-this-floodimpact-secret"

serializer = URLSafeTimedSerializer(SECRET_KEY, salt="floodimpact-auth-v1")
TOKEN_MAX_AGE = 60 * 60 * 24

TABLES = {
    "reports": "hazard_reports",
    "emergency-requests": "emergency_requests",
    "relief-requests": "relief_requests",
    "inventory": "inventory_records"
}
ADMIN_ONLY_READ = {"emergency-requests", "relief-requests"}
PUBLIC_CREATE = {"reports", "emergency-requests", "relief-requests"}


def get_connection():
    database_url = os.environ.get("DATABASE_URL")
    if database_url:
        return psycopg2.connect(
            database_url,
            sslmode=os.environ.get("DB_SSLMODE", "require")
        )
    return psycopg2.connect(**DB_CONFIG)


def initialize_database():
    connection = get_connection()
    try:
        with connection.cursor() as cursor:
            for table in TABLES.values():
                cursor.execute(f"""
                    CREATE TABLE IF NOT EXISTS {table} (
                        id SERIAL PRIMARY KEY,
                        data JSONB NOT NULL,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS app_users (
                    id SERIAL PRIMARY KEY,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL CHECK (role IN ('public', 'admin')),
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

        connection.commit()
    finally:
        connection.close()


def get_user_from_request():
    header = request.headers.get("Authorization", "")

    if not header.startswith("Bearer "):
        return None

    token = header[7:].strip()

    if not token:
        return None

    try:
        payload = serializer.loads(token, max_age=TOKEN_MAX_AGE)
        return {
            "email": payload.get("email"),
            "role": payload.get("role")
        }
    except (BadSignature, SignatureExpired):
        return None


def require_admin():
    user = get_user_from_request()

    if not user or user.get("role") != "admin":
        return None, (
            jsonify({"error": "Admin login required"}),
            401
        )

    return user, None


@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "project": "FloodImpact",
        "message": "Backend is running",
        "status": "success"
    })


@app.route("/api/health", methods=["GET"])
def health():
    connection = None

    try:
        connection = get_connection()
        counts = {}

        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")

            for table in TABLES.values():
                cursor.execute(f"SELECT COUNT(*) FROM {table}")
                counts[table] = cursor.fetchone()[0]

            cursor.execute("SELECT COUNT(*) FROM app_users")
            counts["app_users"] = cursor.fetchone()[0]

        return jsonify({
            "status": "connected",
            "database": os.environ.get(
                "FLOODIMPACT_DB_NAME",
                "floodimpact"
            ),
            "tables": counts
        })

    except Exception as error:
        return jsonify({
            "status": "error",
            "message": str(error)
        }), 500

    finally:
        if connection is not None:
            connection.close()


@app.route("/api/auth/register", methods=["POST"])
def register():
    body = request.get_json(silent=True) or {}

    email = str(body.get("email", "")).strip().lower()
    password = str(body.get("password", ""))

    if (
        "@" not in email
        or len(email) > 254
        or len(password) < 8
        or len(password) > 128
    ):
        return jsonify({
            "error": "Enter a valid email and a password of 8–128 characters"
        }), 400

    connection = get_connection()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO app_users
                (email, password_hash, role)
                VALUES (%s, %s, 'public')
                RETURNING id
                """,
                (email, generate_password_hash(password))
            )

            user_id = cursor.fetchone()[0]

        connection.commit()

        token = serializer.dumps({
            "email": email,
            "role": "public"
        })

        return jsonify({
            "message": "Registration successful",
            "token": token,
            "user": {
                "id": user_id,
                "email": email,
                "role": "public"
            }
        }), 201

    except psycopg2.errors.UniqueViolation:
        connection.rollback()
        return jsonify({
            "error": "An account with this email already exists"
        }), 409

    except Exception as error:
        connection.rollback()
        return jsonify({"error": str(error)}), 500

    finally:
        connection.close()


@app.route("/api/auth/login", methods=["POST"])
def login():
    body = request.get_json(silent=True) or {}

    email = str(body.get("email", "")).strip().lower()
    password = str(body.get("password", ""))

    connection = get_connection()

    try:
        with connection.cursor(cursor_factory=RealDictCursor) as cursor:
            cursor.execute(
                """
                SELECT id, email, password_hash, role
                FROM app_users
                WHERE email = %s
                """,
                (email,)
            )

            user = cursor.fetchone()

        if not user or not check_password_hash(
            user["password_hash"],
            password
        ):
            return jsonify({
                "error": "Invalid email or password"
            }), 401

        token = serializer.dumps({
            "email": user["email"],
            "role": user["role"]
        })

        return jsonify({
            "message": "Login successful",
            "token": token,
            "user": {
                "id": user["id"],
                "email": user["email"],
                "role": user["role"]
            }
        })

    finally:
        connection.close()


@app.route("/api/auth/me", methods=["GET"])
def auth_me():
    user = get_user_from_request()

    if not user:
        return jsonify({"error": "Login required"}), 401

    return jsonify({"user": user})


@app.route("/api/<resource>", methods=["GET"])
def get_records(resource):
    if resource not in TABLES:
        return jsonify({"error": "Invalid resource"}), 404

    user = get_user_from_request()
    table = TABLES[resource]
    connection = get_connection()

    try:
        with connection.cursor(
            cursor_factory=RealDictCursor
        ) as cursor:

            if resource in ADMIN_ONLY_READ and not user:
                return jsonify({
                    "error": "Login required to view your requests"
                }), 401

            if (
                resource in ADMIN_ONLY_READ
                and user.get("role") != "admin"
            ):
                cursor.execute(
                    f"""
                    SELECT data FROM {table}
                    WHERE data->>'owner' = %s
                    ORDER BY id DESC
                    """,
                    (user["email"],)
                )
            else:
                cursor.execute(
                    f"SELECT data FROM {table} ORDER BY id DESC"
                )

            records = [
                row["data"] for row in cursor.fetchall()
            ]

        return jsonify({"records": records})

    finally:
        connection.close()


@app.route("/api/<resource>", methods=["POST"])
def save_record(resource):
    if resource not in TABLES:
        return jsonify({"error": "Invalid resource"}), 404

    record = request.get_json(silent=True)

    if not isinstance(record, dict) or not record.get("id"):
        return jsonify({
            "error": "A valid JSON object with a record ID is required"
        }), 400

    record_id = str(record["id"])
    table = TABLES[resource]
    connection = get_connection()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                f"SELECT id FROM {table} WHERE data->>'id' = %s",
                (record_id,)
            )

            exists = cursor.fetchone() is not None

            current_user = get_user_from_request()

            if (
                resource == "inventory"
                and (
                    not current_user
                    or current_user.get("role") != "admin"
                )
            ):
                return jsonify({
                    "error": "Admin login required to manage inventory"
                }), 401

            if exists:
                _, error_response = require_admin()

                if error_response:
                    return error_response

                cursor.execute(
                    f"""
                    UPDATE {table}
                    SET data = %s
                    WHERE data->>'id' = %s
                    """,
                    (Json(record), record_id)
                )

            else:
                if (
                    resource not in PUBLIC_CREATE
                    and resource != "inventory"
                ):
                    return jsonify({
                        "error": "Creating this record is not permitted"
                    }), 403

                if resource in ADMIN_ONLY_READ:
                    user = get_user_from_request()

                    record["owner"] = (
                        user["email"]
                        if user and user.get("role") == "public"
                        else None
                    )

                cursor.execute(
                    f"INSERT INTO {table} (data) VALUES (%s)",
                    (Json(record),)
                )

        connection.commit()

        return jsonify({
            "message": "Record saved",
            "record": record
        })

    except Exception as error:
        connection.rollback()
        return jsonify({"error": str(error)}), 500

    finally:
        connection.close()


@app.route("/api/<resource>/<record_id>", methods=["PUT"])
def update_record(resource, record_id):
    if resource not in TABLES:
        return jsonify({"error": "Invalid resource"}), 404

    _, error_response = require_admin()

    if error_response:
        return error_response

    record = request.get_json(silent=True)

    if not isinstance(record, dict):
        return jsonify({
            "error": "Valid JSON object required"
        }), 400

    record["id"] = record_id
    connection = get_connection()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                f"""
                UPDATE {TABLES[resource]}
                SET data = %s
                WHERE data->>'id' = %s
                RETURNING id
                """,
                (Json(record), record_id)
            )

            if not cursor.fetchone():
                return jsonify({
                    "error": "Record not found"
                }), 404

        connection.commit()

        return jsonify({
            "message": "Record updated",
            "record": record
        })

    except Exception as error:
        connection.rollback()
        return jsonify({"error": str(error)}), 500

    finally:
        connection.close()


@app.route("/api/<resource>/<record_id>", methods=["DELETE"])
def delete_record(resource, record_id):
    if resource not in TABLES:
        return jsonify({"error": "Invalid resource"}), 404

    _, error_response = require_admin()

    if error_response:
        return error_response

    connection = get_connection()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                f"""
                DELETE FROM {TABLES[resource]}
                WHERE data->>'id' = %s
                """,
                (record_id,)
            )

            deleted = cursor.rowcount

        connection.commit()

        if not deleted:
            return jsonify({
                "error": "Record not found"
            }), 404

        return jsonify({"message": "Record deleted"})

    except Exception as error:
        connection.rollback()
        return jsonify({"error": str(error)}), 500

    finally:
        connection.close()


def create_admin_interactive():
    email = input("Admin email: ").strip().lower()

    password = getpass.getpass(
        "Admin password (minimum 12 characters): "
    )

    if "@" not in email or len(password) < 12:
        print(
            "Use a valid email and a password of at least 12 characters."
        )
        sys.exit(1)

    connection = get_connection()

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO app_users
                (email, password_hash, role)
                VALUES (%s, %s, 'admin')
                ON CONFLICT (email)
                DO UPDATE SET
                    password_hash = EXCLUDED.password_hash,
                    role = 'admin'
                """,
                (email, generate_password_hash(password))
            )

        connection.commit()
        print("Admin account created/updated.")

    finally:
        connection.close()


if __name__ == "__main__":
    if (
        not DB_CONFIG["password"]
        and not os.environ.get("DATABASE_URL")
    ):
        DB_CONFIG["password"] = getpass.getpass(
            "Enter PostgreSQL password for postgres: "
        )

    try:
        initialize_database()

        if "--create-admin" in sys.argv:
            create_admin_interactive()

        else:
            print(
                "PostgreSQL connected. Four data tables and authentication table are ready."
            )

            app.run(
                host=(
                    "0.0.0.0"
                    if os.environ.get("FLOODIMPACT_HOST_PUBLIC") == "1"
                    else "127.0.0.1"
                ),
                port=int(os.environ.get("PORT", "5000")),
                debug=False
            )

    except Exception as error:
        print("Backend startup failed:", error)
