"""Shared projection of approved Catalog release inventory rows."""
import re

CENTRAL_REPOSITORY = "pgextwin/build"
CENTRAL_REPOSITORY_ID = 1405931353

ASSET = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,159}\Z")
EXTENSION_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
LEGACY_REPOSITORY = re.compile(r"pgextwin/([a-z][a-z0-9_]{0,63})\Z")
LEGACY_TAG = re.compile(r"v[0-9]+(?:\.[0-9]+){1,3}(?:-[0-9]{8})?-windows\.[1-9][0-9]*\Z")
CENTRAL_TAG = re.compile(
    r"([a-z][a-z0-9_]{0,63})/(v[0-9]+(?:\.[0-9]+){1,3}(?:-[0-9]{8})?-windows\.[1-9][0-9]*)\Z"
)
SHA64 = re.compile(r"[0-9a-f]{64}\Z")
LICENSE_URL = re.compile(r"https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)"
                         r"/blob/([0-9a-f]{40})/([A-Za-z0-9._/-]+)\Z")


def version_for(upstream, major):
    specific = upstream.get("perPostgresql", {}).get(major, {})
    return specific.get("version", upstream.get("version"))


def pinned_license_url(url):
    match = LICENSE_URL.fullmatch(url) if isinstance(url, str) else None
    return match and not any(p in ("", ".", "..") for p in match[3].split("/"))


def license_for(license_info):
    urls = license_info.get("evidenceUrls") if isinstance(license_info, dict) else None
    if (not isinstance(license_info, dict) or set(license_info) != {"name", "evidenceUrls"}
            or not isinstance(license_info["name"], str) or not license_info["name"].strip()
            or not isinstance(urls, list) or not urls
            or not all(pinned_license_url(url) for url in urls)):
        raise ValueError("Missing or invalid version-specific license evidence")
    return license_info


def license_pins(license_info):
    return [LICENSE_URL.fullmatch(url).groups() for url in license_for(license_info)["evidenceUrls"]]


def validate_release_tag(repo, tag, *, extension=None):
    """Validate release tag against repo route and return the owning extension name."""
    if not isinstance(repo, str) or not isinstance(tag, str):
        raise ValueError("Public Release repository and tag must be strings")
    if extension is not None and (not isinstance(extension, str) or not EXTENSION_NAME.fullmatch(extension)):
        raise ValueError("Invalid extension name")

    if repo == CENTRAL_REPOSITORY:
        match = CENTRAL_TAG.fullmatch(tag)
        if not match:
            raise ValueError("Central Release tag must match OD-01 <extension>/v...-windows.<n>")
        tag_extension = match.group(1)
        if extension is not None and tag_extension != extension:
            raise ValueError(
                f"Central Release tag extension '{tag_extension}' does not match '{extension}'"
            )
        return tag_extension

    repo_match = LEGACY_REPOSITORY.fullmatch(repo)
    if not repo_match:
        raise ValueError(f"Unsupported Release repository: {repo}")
    repo_extension = repo_match.group(1)
    if extension is not None and repo_extension != extension:
        raise ValueError(
            f"Legacy Release repository '{repo}' does not match extension '{extension}'"
        )
    if "/" in tag or not ASSET.fullmatch(tag):
        raise ValueError("Legacy Release tag must not contain slashes and must be a safe tag")
    return repo_extension


def release_assets(repo, tag, release, *, extension=None):
    try:
        validate_release_tag(repo, tag, extension=extension)
    except ValueError as exc:
        raise ValueError(f"Public Release identity mismatch: {exc}") from exc
    release_id = release.get("id")
    if (type(release_id) is not int or release_id <= 0 or
        release.get("tag_name") != tag or release.get("draft") is not False or
        not isinstance(release.get("published_at"), str)):
        raise ValueError("Public Release identity mismatch")
    assets = {}
    used = set()
    for item in release["assets"]:
        asset = item["name"]
        ident = item["id"]
        if (not isinstance(asset, str) or not ASSET.fullmatch(asset) or
            type(ident) is not int or ident <= 0 or ident in used or
            asset in assets or item.get("state") != "uploaded" or
            item.get("browser_download_url") !=
                f"https://github.com/{repo}/releases/download/{tag}/{asset}"):
            raise ValueError("Unsafe, duplicate, or moved Release asset")
        used.add(ident)
        assets[asset] = item
    return release_id, assets


def match_zip(repo, tag, major, pg, assets, *, extension=None):
    filename = pg["asset"]
    digest = pg["sha256"]
    name = validate_release_tag(repo, tag, extension=extension)
    url = f"https://github.com/{repo}/releases/download/{tag}/{filename}"
    if (not isinstance(filename, str) or not ASSET.fullmatch(filename) or
        not filename.startswith(name + "-") or
        not filename.endswith(f"-pg{major}-windows-x64.zip") or
        not isinstance(digest, str) or not SHA64.fullmatch(digest) or
        pg.get("downloadUrl", url) != url or filename not in assets or
        assets[filename].get("digest") != "sha256:" + digest or
        ("assetId" in pg and (type(pg["assetId"]) is not int or
                             pg["assetId"] != assets[filename]["id"]))):
        raise ValueError("Catalog ZIP does not match public Release")
    return assets[filename]["id"]
