# SPDX-License-Identifier: MIT

import hashlib
import os
from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any, Dict, List, Optional


class PayloadArtifactsHashes(str, Enum):
    """The supported hashes of `ArtifactsInfo`"""

    blake2b_256 = "blake2b-256"
    sha256 = "sha256"


@dataclass
class ArtifactInfo:
    """The target information of a `Targets` role."""

    # An integer length in bytes
    # https://theupdateframework.github.io/specification/latest/#metapath-length
    length: int
    hashes: Dict[PayloadArtifactsHashes, str]
    custom: Optional[Dict[str, Any]]


@dataclass
class Artifact:
    """An artifact of `AddPayload`"""

    info: ArtifactInfo
    path: str


@dataclass
class AddPayload:
    """The `POST /api/v1/artifacts/` required payload."""

    artifacts: List[Artifact]
    # Whether to add the id of the task in custom
    add_task_id_to_custom: bool = False
    # Whether to publish the artifacts
    publish_artifacts: bool = True

    def to_dict(self):
        return asdict(self)


@dataclass
class DeletePayload:
    """The `POST /api/v1/artifacts/delete` required payload."""

    artifacts: List[str]

    def to_dict(self):
        return asdict(self)


def calculate_hash(
    filepath: str, hash_algorithm: PayloadArtifactsHashes
) -> str:
    """Calculate the selected hash of the given file.

    :param filepath: The file path to calculate the hash.
    :param hash_algorithm: The hash algorithm to use.
    """

    hasher = (
        hashlib.blake2b(digest_size=32)
        if hash_algorithm is PayloadArtifactsHashes.blake2b_256
        else hashlib.new(hash_algorithm.value)
    )

    # 8kB chunk size
    chunk_size_bytes = 8 * 1024

    with open(filepath, "rb") as file:
        # We calculate the hash of the file in chunks as to not load it all
        # at once in memory.
        for chunk in iter(lambda: file.read(chunk_size_bytes), b""):
            hasher.update(chunk)

    return hasher.hexdigest()


def calculate_blake2b_256(filepath: str) -> str:
    """Calculate the blake2b-256 hash of the given file."""

    return calculate_hash(filepath, PayloadArtifactsHashes.blake2b_256)


def create_artifact_add_payload_from_filepath(
    filepath: str,
    path: Optional[str],
    hash_algorithm: PayloadArtifactsHashes = (
        PayloadArtifactsHashes.blake2b_256
    ),
) -> Dict[str, Any]:
    """
    Create the payload for the API request of `POST api/v1/artifacts/`.
    The selected hash algorithm is used to hash the file.

    :param filepath: The file path to calculate the hash.
    :param path: The path defined in the metadata for the artifact.
    :param hash_algorithm: The hash algorithm to use.
    """

    length: int = os.path.getsize(filepath)
    artifact_hash: str = calculate_hash(filepath, hash_algorithm)

    if path:
        payload_path = f"{path.rstrip('/')}/{filepath.split('/')[-1]}"
    else:
        payload_path = f"{filepath.split('/')[-1]}"

    payload = AddPayload(
        artifacts=[
            Artifact(
                info=ArtifactInfo(
                    length=length,
                    hashes={hash_algorithm: artifact_hash},
                    custom=None,
                ),
                path=payload_path,
            )
        ]
    )

    return payload.to_dict()


def create_artifact_delete_payload_from_filepath(path: str) -> Dict[str, Any]:
    """
    Create the payload for the API request of `POST api/v1/artifacts/delete`.
    """

    payload = DeletePayload(artifacts=[path])

    return payload.to_dict()
