"""Verify Redactera update metadata and renew only its timestamp."""

import argparse
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.serialization import load_pem_private_key
from securesystemslib.signer import CryptoSigner
from tuf.api.exceptions import UnsignedMetadataError
from tuf.api.metadata import MetaFile, Metadata, Root, Snapshot, Targets, Timestamp


def now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def numbered_files(directory, role):
    result = {}
    for path in directory.glob(f"*.{role}.json"):
        version = path.name.split(".", 1)[0]
        if re.fullmatch(r"[1-9][0-9]*", version):
            result[int(version)] = path
    return result


def trusted_roots(bootstrap, directory):
    initial = Metadata.from_file(str(bootstrap))
    if not isinstance(initial.signed, Root):
        raise ValueError("Expected a trusted bootstrap root")
    initial.verify_delegate("root", initial)
    chain = [initial]
    for version, path in sorted(numbered_files(directory, "root").items()):
        previous = chain[-1]
        if version <= previous.signed.version:
            continue
        root = Metadata.from_file(str(path))
        if not isinstance(root.signed, Root) or root.signed.version != version or version != previous.signed.version + 1:
            raise ValueError(f"Root chain is incomplete at {path.name}")
        previous.verify_delegate("root", root)
        root.verify_delegate("root", root)
        chain.append(root)
    if chain[-1].signed.is_expired():
        raise ValueError("The current root has expired")
    return chain


def verify_authority(roots, roles):
    for root in reversed(roots):
        try:
            for role, metadata in roles.items():
                root.verify_delegate(role, metadata)
            return
        except UnsignedMetadataError:
            continue
    raise ValueError("Metadata was not signed by the authorized roles")


def current_release(directory, roots):
    snapshots = numbered_files(directory, "snapshot")
    if not snapshots:
        return None
    version = max(snapshots)
    snapshot_bytes = snapshots[version].read_bytes()
    snapshot = Metadata.from_bytes(snapshot_bytes)
    if not isinstance(snapshot.signed, Snapshot) or snapshot.signed.version != version:
        raise ValueError("Snapshot version does not match its filename")
    info = snapshot.signed.meta["targets.json"]
    targets_bytes = (directory / f"{info.version}.targets.json").read_bytes()
    info.verify_length_and_hashes(targets_bytes)
    targets = Metadata.from_bytes(targets_bytes)
    if not isinstance(targets.signed, Targets) or targets.signed.version != info.version:
        raise ValueError("Targets version does not match the signed snapshot")
    verify_authority(roots, {"snapshot": snapshot, "targets": targets})
    return snapshot, targets, snapshot_bytes


def signed_with(root, role, record, key_bytes):
    metadata = Metadata(record)
    metadata.sign(CryptoSigner(load_pem_private_key(key_bytes, password=None)))
    root.verify_delegate(role, metadata)
    return metadata


def refresh_timestamp(args):
    roots = trusted_roots(args.bootstrap, args.metadata)
    root = roots[-1]
    current = current_release(args.metadata, [root])
    if current is None:
        raise ValueError("No signed snapshot is available")
    snapshot, targets, snapshot_bytes = current
    at = now()
    upper_expiry = min(root.signed.expires, snapshot.signed.expires, targets.signed.expires)
    if upper_expiry <= at:
        raise ValueError("Root, snapshot or targets have expired. Renew that role first.")
    timestamp_path = args.metadata / "timestamp.json"
    previous_version = 0
    if timestamp_path.exists():
        previous = Metadata.from_file(str(timestamp_path))
        if not isinstance(previous.signed, Timestamp):
            raise ValueError("Expected timestamp metadata")
        # An authorized key rotation can leave the last timestamp signed by the previous root.
        verify_authority(roots, {"timestamp": previous})
        if snapshot.signed.version < previous.signed.snapshot_meta.version:
            raise ValueError("Refusing to renew an older snapshot")
        previous_version = previous.signed.version
    timestamp = Timestamp(version=previous_version + 1, expires=min(at + timedelta(days=14), upper_expiry),
                          snapshot_meta=MetaFile.from_data(snapshot.signed.version, snapshot_bytes, ["sha256"]))
    key = args.timestamp_key.read_bytes() if args.timestamp_key else os.environ["REDACTERA_TIMESTAMP_KEY"].encode()
    signed_with(root, "timestamp", timestamp, key).to_file(str(timestamp_path))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--metadata", type=Path, required=True)
    parser.add_argument("--bootstrap", type=Path, required=True)
    parser.add_argument("--timestamp-key", type=Path)
    refresh_timestamp(parser.parse_args())
