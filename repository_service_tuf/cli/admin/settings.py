# SPDX-License-Identifier: MIT

from dynaconf import LazySettings
from rich.prompt import Confirm
from rich.table import Table

from repository_service_tuf.cli import click, console
from repository_service_tuf.cli.admin import admin
from repository_service_tuf.cli.admin.helpers import _PositiveIntPrompt
from repository_service_tuf.helpers import api_client
from repository_service_tuf.helpers.api_client import URL, Methods


def _get_expirations(settings: LazySettings) -> dict[str, int]:
    response = api_client.request_server(
        settings.SERVER,
        URL.CONFIG.value,
        Methods.GET,
        headers=settings.HEADERS,
    )
    if response.status_code != 200:
        raise click.ClickException(
            f"Failed to load repository settings ({response.status_code}): "
            f"{response.text}"
        )

    try:
        data = response.json()["data"]
    except (ValueError, KeyError, TypeError) as e:
        raise click.ClickException("Invalid repository settings") from e

    if not isinstance(data, dict):
        raise click.ClickException("Invalid repository settings")

    # The API also returns root and delegated role settings.
    expirations = {}
    for role in ("timestamp", "snapshot", "targets", "bins"):
        if role == "targets" and data.get("targets_online_key") is False:
            continue
        key = f"{role}_expiration"
        if key not in data:
            continue
        days = data[key]
        if type(days) is not int or days < 1:
            raise click.ClickException(f"Invalid expiration for {role}")
        expirations[role] = days

    if not expirations:
        raise click.ClickException("No online role expirations found")

    return expirations


@admin.command()
@click.pass_context
def settings(context: click.Context) -> None:
    """View and update the expiration policy for online roles."""
    config = context.obj["settings"]
    if not config.get("SERVER"):
        raise click.ClickException(
            "Set '--api-server' on 'rstuf admin' or 'SERVER' in .rstuf.yml."
        )

    current = _get_expirations(config)
    table = Table("Role", "Expiry (days)", title="Online role settings")
    for role, days in current.items():
        table.add_row(role, str(days))
    console.print(table)

    if not Confirm.ask("Change the expiration policy?", default=False):
        return

    changes = {}
    for role, days in current.items():
        new_days = _PositiveIntPrompt.ask(
            f"Days until expiry for {role}", default=days
        )
        if new_days != days:
            changes[role] = new_days

    if not changes:
        console.print("No changes to apply.")
        return

    for role, days in changes.items():
        console.print(f"{role} (days): {current[role]} → {days}")
    if not Confirm.ask("Apply these changes?", default=False):
        return

    task_id = api_client.send_payload(
        settings=config,
        url=URL.CONFIG.value,
        method=Methods.PUT,
        payload={"settings": {"expiration": changes}},
        expected_msg="Settings successfully submitted.",
        command_name="Settings update",
    )
    task = api_client.task_status(task_id, config, "Settings update status:")
    details = task["result"].get("details") or {}
    if invalid := details.get("invalid_roles"):
        raise click.ClickException(
            f"Could not update expiration for: {', '.join(invalid)}"
        )
    console.print("Expiration policy updated.")
