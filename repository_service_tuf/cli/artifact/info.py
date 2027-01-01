# SPDX-License-Identifier: MIT

import json
from pathlib import Path

from click import Context
from tuf.api.exceptions import DownloadError, RepositoryError
from tuf.ngclient import Updater

from repository_service_tuf.cli import click
from repository_service_tuf.cli.artifact import artifact, download


@artifact.command()
@download.root_option
@download.metadata_url_option
@click.argument("artifact_name")
@click.pass_context
def info(
    context: Context,
    root: str | None,
    metadata_url: str | None,
    artifact_name: str,
) -> None:
    """Show verified TUF metadata without downloading the artifact."""
    repository = download.get_repository(context)
    metadata_url, root = download.get_metadata_options(
        repository, metadata_url, root
    )
    metadata_dir = download._build_metadata_dir(metadata_url)

    try:
        bootstrap = None
        if root is not None:
            bootstrap = download._load_trusted_root(root)
        elif not Path(metadata_dir, "root.json").is_file():
            root_url = f"{metadata_url.rstrip('/')}/1.root.json"
            click.echo(f"Trust-on-First-Use: fetching {root_url}", err=True)
            bootstrap = download._load_root_from_url(root_url)

        updater = Updater(
            metadata_dir=metadata_dir,
            metadata_base_url=metadata_url,
            bootstrap=bootstrap,
        )
        target = download.get_target_info(updater, artifact_name)
    except (OSError, RepositoryError, DownloadError) as e:
        raise click.ClickException(
            f"Failed to get metadata for {artifact_name}: {e}"
        ) from e

    click.echo(json.dumps({**target.to_dict(), "path": target.path}, indent=2))
