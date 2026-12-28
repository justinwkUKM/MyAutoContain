"""Generate ephemeral Terraform inputs or initialize a new Cloud SQL lab."""

import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import psycopg
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from psycopg import sql


def material():
    def private():
        return ec.generate_private_key(ec.SECP256R1())

    def pem(key):
        return key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode()

    issuer = private()
    return dict(
        bootstrap=secrets.token_urlsafe(32),
        JWT_PRIVATE_PEM=pem(issuer),
        JWT_PUBLIC_PEM=issuer.public_key()
        .public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        .decode(),
        CAEP_PRIVATE_PEM=pem(private()),
        DECOY_CANARY_KEY=secrets.token_hex(32),
        DECOY_MASTER_KEY=secrets.token_hex(32),
    )


def initialize(conn, roles):
    schema = Path(__file__).resolve().parents[1].joinpath("init.sql").read_text()
    # The local login roles become non-login permission groups in Cloud SQL.
    for role in ("pep_reader", "engine_writer", "auditor_ro"):
        schema = schema.replace(f"LOGIN PASSWORD '{role}_local_dev'", "NOLOGIN")
    if "LOGIN PASSWORD" in schema:
        raise RuntimeError("Unguarded login in cloud schema")
    conn.execute(schema)
    for service, name in roles.items():
        group = "pep_reader" if service == "gateway" else "engine_writer"
        conn.execute(
            sql.SQL("GRANT {} TO {}").format(
                sql.Identifier(group), sql.Identifier(name)
            )
        )
    conn.execute("ALTER ROLE vela_bootstrap PASSWORD NULL")


def bootstrap():
    def output(name):
        return json.loads(
            subprocess.check_output(["terraform", "output", "-json", name])
        )

    instance = output("cloud_sql_connection_name")
    roles = output("db_roles")
    password = json.loads(os.environ.pop("TF_VAR_lab_material"))["bootstrap"]
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="mac-") as tmp:
        proxy = subprocess.Popen(
            [
                "cloud-sql-proxy",
                "--gcloud-auth",
                "--quota-project",
                instance.split(":")[0],
                "--unix-socket",
                tmp,
                instance,
            ]
        )
        try:
            for _ in range(60):
                if proxy.poll() is not None:
                    raise RuntimeError("Cloud SQL Auth Proxy exited early")
                try:
                    conn = psycopg.connect(
                        host=f"{tmp}/{instance}",
                        dbname="myautocontain",
                        user="vela_bootstrap",
                        password=password,
                        connect_timeout=4,
                    )
                    break
                except psycopg.OperationalError:
                    time.sleep(1)
            else:
                raise RuntimeError("Could not initialize Cloud SQL through the proxy")
            with conn:
                initialize(conn, roles)
        finally:
            proxy.terminate()
            proxy.wait(timeout=10)


if __name__ == "__main__":
    if sys.argv[1:] == ["material"]:
        if sys.stdout.isatty():
            raise SystemExit(
                "Use deploy.sh to pipe ephemeral credentials into Terraform"
            )
        print(json.dumps(material()))
    elif sys.argv[1:] == ["initialize"]:
        bootstrap()
    else:
        raise SystemExit("Use deploy.sh")
