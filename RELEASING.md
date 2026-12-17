# Releasing nkeys

The manual `publish.yml` workflow builds a source distribution and a wheel
from a version tag. Pushing a commit, opening a pull request or creating a tag
does not start a publication.

## One-time setup

Create the `pypi` environment in GitHub with release reviewers and limit its
deployment branches and tags to version tags. Configure a
[PyPI trusted publisher](https://docs.pypi.org/trusted-publishers/)
for project `nkeys`, repository `nats-io/nkeys.py`, workflow `publish.yml`
and environment `pypi`. The job uses a short-lived identity token.

## Prepare a version

1. Update `__version__` in `src/nkeys/__init__.py` and run `uv lock`.
2. Run `make ci`, `uv run --locked --extra pq pytest` and the
   [conformance checks](tests/conformance/README.md).
3. In a clean checkout run `uv build --no-sources` and
   `sh scripts/check-wheel.sh`. Submit the version changes for review.

## Publish an approved release

Tag the reviewed commit on main as `vX.Y.Z` and push that tag.
Run `gh workflow run publish.yml --repo nats-io/nkeys.py --ref vX.Y.Z`
with the actual version tag. The build checks the tag against the installed
wheel version and tests the package with and without the PQ extra.
Review the run and approve the deployment to `pypi`. Only the publishing
job receives permission to request an identity token. It downloads the
checked distributions from the same run without checking out source code.

Confirm that both files appear on [PyPI](https://pypi.org/project/nkeys/#files)
before announcing the release.
