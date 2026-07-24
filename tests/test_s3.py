"""Adapter test for the S3/MinIO ``Storage`` port (``autopsy.storage.s3``).

SKIPS unless a reachable S3-compatible endpoint is configured. Configure it via the standard
nested env vars, e.g.::

    AUTOPSY_STORAGE__BACKEND=s3
    AUTOPSY_STORAGE__ENDPOINT=http://localhost:9000
    AUTOPSY_STORAGE__BUCKET=autopsy-test
    AUTOPSY_STORAGE__ACCESS_KEY=minioadmin
    AUTOPSY_STORAGE__SECRET_KEY=minioadmin

Without that (the default local dev box, CI without a side-car), every test here is skipped — it
never fails for lack of infrastructure. A live run is also gated behind the ``integration`` marker.
"""

from __future__ import annotations

import uuid

import pytest

from autopsy.config import StorageSettings
from autopsy.domain.ports import Storage

pytestmark = pytest.mark.integration

boto3 = pytest.importorskip("boto3")
from botocore.exceptions import BotoCoreError, ClientError  # noqa: E402

from autopsy.storage.s3 import S3Storage  # noqa: E402


def _settings_from_env() -> StorageSettings:
    s = StorageSettings()  # picks up AUTOPSY_STORAGE__* from the environment
    return s


@pytest.fixture(scope="module")
def s3_storage() -> S3Storage:
    """A live ``S3Storage``, or skip if nothing is configured/reachable."""
    settings = _settings_from_env()
    if settings.backend != "s3" or not settings.bucket or not settings.endpoint:
        pytest.skip("no S3/MinIO configured (set AUTOPSY_STORAGE__BACKEND=s3 + endpoint/bucket)")

    try:
        store = S3Storage(settings)
        # Probe reachability + bucket existence cheaply; skip rather than fail when offline.
        store._client.head_bucket(Bucket=settings.bucket)
    except (ClientError, BotoCoreError, OSError, ValueError) as exc:
        pytest.skip(f"S3 endpoint not reachable / bucket missing: {exc}")
    return store


def test_is_storage_port(s3_storage: S3Storage) -> None:
    """Runtime-checkable conformance to the Storage Protocol (drop-in for LocalStorage)."""
    assert isinstance(s3_storage, Storage)


async def test_put_get_roundtrip(s3_storage: S3Storage) -> None:
    key = f"test/{uuid.uuid4().hex}.bin"
    payload = b"MZ\x90\x00 fake projector bytes"

    uri = await s3_storage.put(key, payload)
    assert uri == f"s3://{s3_storage._bucket}/{key}"

    assert await s3_storage.get(key) == payload


async def test_exists_true_and_false(s3_storage: S3Storage) -> None:
    key = f"test/{uuid.uuid4().hex}.bin"
    assert await s3_storage.exists(key) is False

    await s3_storage.put(key, b"present")
    assert await s3_storage.exists(key) is True


def test_workspace_path_is_a_real_local_dir(s3_storage: S3Storage) -> None:
    """Tools shell out to real files: workspace_path must be a materialized local dir."""
    from pathlib import Path

    path = s3_storage.workspace_path("job-s3-test")
    p = Path(path)
    assert p.is_dir()
    # Idempotent / stable across calls.
    assert s3_storage.workspace_path("job-s3-test") == path
