# Copyright 2026 STOA Platform Authors
# SPDX-License-Identifier: Apache-2.0
"""Extend the stock realm for a disposable CAB-2997 Compose project."""

import json
import os
import subprocess
import sys
from pathlib import Path

import probe


def merge_realm(stock, fixture):
    probe.require(stock["realm"] == "stoa", "Expected the original stoa realm import")
    clients = stock["clients"]
    new_clients = fixture["clients"]
    collisions = {client["clientId"] for client in clients} & {
        client["clientId"] for client in new_clients
    }
    probe.require(not collisions, "A proof client already exists in the source realm")
    scopes = stock["clientScopes"]
    (read_scope,) = fixture["clientScopes"]
    existing = [scope for scope in scopes if scope["name"] == read_scope["name"]]
    if existing:
        probe.require(
            len(existing) == 1
            and existing[0]["protocol"] == read_scope["protocol"]
            and existing[0]["attributes"]["include.in.token.scope"] == "true"
            and not existing[0].get("protocolMappers"),
            "The original stoa:read scope is incompatible with the proof",
        )
    return {
        **stock,
        "clients": clients + new_clients,
        "clientScopes": scopes if existing else scopes + [read_scope],
    }


def prepare(source, root):
    stock = json.loads(source.read_bytes())
    identities = root / "identities"
    identities.mkdir(mode=0o700)
    probe.fixtures(identities)
    fixture_path = identities / f"{probe.REALM}-realm.json"
    merged = merge_realm(stock, json.loads(fixture_path.read_bytes()))
    with (root / "stoa-realm.json").open("xb") as file:
        file.write(probe.compact(merged))
        os.fchmod(file.fileno(), 0o644)  # Keycloak reads the file as a non-root user.
    fixture_path.unlink()


if __name__ == "__main__":
    os.umask(0o077)
    try:
        prepare(Path(sys.argv[1]), Path(sys.argv[2]))
    except probe.ProofFailure as failure:
        sys.exit(f"Realm preparation failed: {failure}")
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        sys.exit(
            "Realm preparation failed to read the stock import or generate disposable identities."
        )
