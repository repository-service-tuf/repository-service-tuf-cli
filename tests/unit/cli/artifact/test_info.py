# SPDX-License-Identifier: MIT

import base64
import json
from pathlib import Path
from unittest.mock import patch

import pytest
from tuf.api.exceptions import DownloadError, RepositoryError
from tuf.api.metadata import TargetFile

from repository_service_tuf.cli import rstuf
from repository_service_tuf.cli.artifact import download, info

METADATA_URL = "https://example.org/metadata"
ARTIFACT = "packages/client.tar.gz"


@pytest.fixture
def root_data(root, ed25519_signer):
    root.signed.add_key(ed25519_signer.public_key, "root")
    root.sign(ed25519_signer)
    return root.to_bytes()


@pytest.fixture
def updater(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    with patch.object(info, "Updater", autospec=True) as updater_cls:
        yield updater_cls


def test_info_from_repository(client, tmp_path, root_data, updater):
    config = tmp_path / "rstuf.yml"
    config.write_text(
        "CURRENT_REPOSITORY: example\n"
        "REPOSITORIES:\n"
        "  example:\n"
        f"    metadata_url: {METADATA_URL}\n"
        f"    trusted_root: {base64.b64encode(root_data).decode()}\n"
        "    download_dir: downloads\n"
    )
    target = TargetFile.from_data(ARTIFACT, b"hello", ["sha256", "sha512"])
    target.unrecognized_fields["custom"] = {"version": "1.0"}
    client_updater = updater.return_value
    client_updater.get_targetinfo.return_value = target

    result = client.invoke(
        rstuf, ["-c", str(config), "artifact", "info", ARTIFACT]
    )

    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == {
        "path": ARTIFACT,
        "length": 5,
        "hashes": target.hashes,
        "custom": {"version": "1.0"},
    }
    updater.assert_called_once_with(
        metadata_dir=download._build_metadata_dir(METADATA_URL),
        metadata_base_url=METADATA_URL,
        bootstrap=root_data,
    )
    client_updater.refresh.assert_called_once_with()
    client_updater.get_targetinfo.assert_called_once_with(ARTIFACT)
    client_updater.find_cached_target.assert_not_called()
    client_updater.download_target.assert_not_called()
    assert not (tmp_path / "downloads").exists()


def test_info_overrides_repository(client, tmp_path, root_data, updater):
    config = tmp_path / "rstuf.yml"
    config.write_text(
        "CURRENT_REPOSITORY: example\n"
        "REPOSITORIES:\n"
        "  example:\n"
        "    metadata_url: https://other.example.org\n"
        "    trusted_root: invalid\n"
    )
    root = tmp_path / "root.json"
    root.write_bytes(root_data)
    target = TargetFile.from_data(ARTIFACT, b"")
    updater.return_value.get_targetinfo.return_value = target

    result = client.invoke(
        rstuf,
        [
            "-c",
            str(config),
            "artifact",
            "info",
            "-m",
            METADATA_URL,
            "-r",
            str(root),
            ARTIFACT,
        ],
    )

    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == {
        "path": ARTIFACT,
        "length": 0,
        "hashes": target.hashes,
    }
    assert updater.call_args.kwargs["metadata_base_url"] == METADATA_URL
    assert updater.call_args.kwargs["bootstrap"] == root_data


@pytest.mark.parametrize("cached", [False, True])
def test_info_without_explicit_root(
    client, test_context, tmp_path, root_data, updater, cached
):
    url = METADATA_URL + "/"
    if cached:
        metadata_dir = Path(download._build_metadata_dir(url))
        metadata_dir.mkdir(parents=True)
        (metadata_dir / "root.json").write_bytes(root_data)
    updater.return_value.get_targetinfo.return_value = TargetFile.from_data(
        ARTIFACT, b"data"
    )

    with patch.object(
        download, "_load_root_from_url", return_value=root_data
    ) as load:
        result = client.invoke(
            info.info, ["-m", url, ARTIFACT], obj=test_context
        )

    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["path"] == ARTIFACT
    if cached:
        load.assert_not_called()
        assert updater.call_args.kwargs["bootstrap"] is None
    else:
        load.assert_called_once_with(f"{METADATA_URL}/1.root.json")
        assert updater.call_args.kwargs["bootstrap"] == root_data
        assert "Trust-on-First-Use" in result.stderr
    assert not (tmp_path / "downloads").exists()


@pytest.mark.parametrize(
    "options, message",
    [
        ([], "Please specify metadata url"),
        (["-m", METADATA_URL, "-r", "{}"], "Invalid trusted root metadata"),
    ],
)
def test_info_invalid_options(client, test_context, updater, options, message):
    result = client.invoke(info.info, [*options, ARTIFACT], obj=test_context)

    assert result.exit_code == 1
    assert message in result.stderr
    assert not result.stdout
    updater.assert_not_called()


@pytest.mark.parametrize(
    "error", [None, RepositoryError("expired"), DownloadError("unavailable")]
)
def test_info_lookup_failure(client, test_context, root_data, updater, error):
    updater.return_value.refresh.side_effect = error
    updater.return_value.get_targetinfo.return_value = None
    result = client.invoke(
        info.info,
        [ARTIFACT, "-m", METADATA_URL, "-r", root_data.decode()],
        obj=test_context,
    )

    assert result.exit_code == 1
    assert not result.stdout
    assert ARTIFACT in result.stderr
    if error:
        assert str(error) in result.stderr
        updater.return_value.get_targetinfo.assert_not_called()
    else:
        assert "not trusted by TUF repository" in result.stderr
    updater.return_value.download_target.assert_not_called()
