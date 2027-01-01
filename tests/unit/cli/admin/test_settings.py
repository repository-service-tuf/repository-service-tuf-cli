# SPDX-License-Identifier: MIT

from unittest.mock import Mock, call

import pytest

from repository_service_tuf.cli import rstuf
from repository_service_tuf.helpers import api_client
from repository_service_tuf.helpers.api_client import Methods

SERVER = "https://rstuf.example.com"


def response(data, status=200, message="Current Settings"):
    result = Mock(status_code=status, text=message)
    result.json.return_value = {"data": data, "message": message}
    return result


@pytest.fixture
def request_server(monkeypatch):
    request = Mock()
    monkeypatch.setattr(api_client, "request_server", request)
    return request


@pytest.fixture
def run_settings(client, tmp_path):
    config = tmp_path / "rstuf.yml"

    def run(inputs="", *options):
        return client.invoke(
            rstuf,
            ["-c", str(config), "admin", *options, "settings"],
            input=inputs,
        )

    return run


def test_update_settings(run_settings, request_server):
    request_server.side_effect = [
        response(
            {
                "root_expiration": 365,
                "timestamp_expiration": 1,
                "snapshot_expiration": 7,
                "targets_expiration": 90,
                "bins_expiration": 10,
                "online_key": "private config value",
            }
        ),
        response({"task_id": "abc"}, 202, "Settings successfully submitted."),
        response({"state": "SUCCESS", "result": {"status": True}}),
    ]
    result = run_settings(
        "y\n0\n-1\nabc\n2\n\n90\n14\ny\n",
        "--api-server",
        SERVER,
        "--headers",
        "Authorization: Bearer token",
    )

    assert result.exit_code == 0, result.output
    assert "root" not in result.output
    assert "private config value" not in result.output
    assert "Please enter a valid positive integer" in result.output
    assert "Days until expiry for snapshot (7)" in result.output
    assert "timestamp (days): 1 → 2" in result.output
    assert "bins (days): 10 → 14" in result.output
    assert "Expiration policy updated." in result.output
    headers = {"Authorization": "Bearer token"}
    assert request_server.call_args_list == [
        call(SERVER, "api/v1/config/", Methods.GET, headers=headers),
        call(
            SERVER,
            "api/v1/config/",
            Methods.PUT,
            {"settings": {"expiration": {"timestamp": 2, "bins": 14}}},
            headers=headers,
        ),
        call(SERVER, "api/v1/task/?task_id=abc", Methods.GET, headers=headers),
    ]


@pytest.mark.parametrize(
    "inputs, expected",
    [
        ("\n", "Change the expiration policy?"),
        ("y\n\n\n", "No changes to apply."),
        ("y\n3\n\nn\n", "Apply these changes?"),
    ],
)
def test_no_update(run_settings, request_server, tmp_path, inputs, expected):
    (tmp_path / "rstuf.yml").write_text(f"SERVER: {SERVER}\n")
    request_server.return_value = response(
        {
            "timestamp_expiration": 1,
            "snapshot_expiration": 7,
            "targets_online_key": False,
            "targets_expiration": 90,
        }
    )

    result = run_settings(inputs)

    assert result.exit_code == 0, result.output
    assert expected in result.output
    assert "timestamp" in result.output
    assert "targets" not in result.output
    assert "bins" not in result.output
    request_server.assert_called_once_with(
        SERVER, "api/v1/config/", Methods.GET, headers=None
    )


def test_missing_server(run_settings, request_server):
    result = run_settings()

    assert result.exit_code == 1
    assert "--api-server" in result.output
    request_server.assert_not_called()


@pytest.mark.parametrize(
    "data, error",
    [
        (None, "Invalid repository settings"),
        ({"root_expiration": 365}, "No online role expirations"),
        ({"snapshot_expiration": False}, "Invalid expiration for snapshot"),
        ({"bins_expiration": 0}, "Invalid expiration for bins"),
    ],
)
def test_invalid_config(run_settings, request_server, data, error):
    request_server.return_value = response(data)
    result = run_settings("", "--api-server", SERVER)

    assert result.exit_code == 1
    assert error in result.output
    assert request_server.call_count == 1


def test_invalid_json(run_settings, request_server):
    request_server.return_value = response(None)
    request_server.return_value.json.side_effect = ValueError()
    result = run_settings("", "--api-server", SERVER)

    assert result.exit_code == 1
    assert "Invalid repository settings" in result.output


def test_load_error(run_settings, request_server):
    request_server.return_value = response(None, 404, "Not bootstrapped")
    result = run_settings("", "--api-server", SERVER)

    assert result.exit_code == 1
    assert "Not bootstrapped" in result.output
    assert "Change the expiration policy?" not in result.output


def test_rejected_update(run_settings, request_server):
    request_server.side_effect = [
        response({"timestamp_expiration": 1}),
        response(None, 403, "Forbidden"),
    ]
    result = run_settings("y\n2\ny\n", "--api-server", SERVER)

    assert result.exit_code == 1
    assert "Forbidden" in result.output
    assert request_server.call_count == 2


def test_invalid_roles_in_successful_task(run_settings, request_server):
    request_server.side_effect = [
        response({"bins_expiration": 1}),
        response({"task_id": "abc"}, 202, "Settings successfully submitted."),
        response(
            {
                "state": "SUCCESS",
                "result": {
                    "status": True,
                    "details": {"invalid_roles": ["bins"]},
                },
            }
        ),
    ]
    result = run_settings("y\n2\ny\n", "--api-server", SERVER)

    assert result.exit_code == 1
    assert "Could not update expiration for: bins" in result.output
    assert "Expiration policy updated." not in result.output
