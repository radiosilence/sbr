# /// script
# requires-python = ">=3.11"
# dependencies = ["pyjwt[crypto]>=2.8"]
# ///
"""Set an uploaded build's "What to Test", give it to the public TestFlight
group and submit it for beta review.

    uv run apple/tools/open-beta.py [--internal] <build-number> [what-to-test]

Uploading only reaches internal testers. External testers, who join through
the "open beta" group's public link, get a build only once it is in that group
and Apple's beta review has passed it, so a public upload is handed on here.
It waits until App Store Connect has processed each build with that number
(iOS and tvOS share one) and made it available for external testing, sets its
"What to Test" text and adds it to the group. Run again on the same build,
it changes nothing. The text defaults to `mise run changelog --notes`, the
shared task from repo-tools: the changelog entries since the latest release,
or that release's own when nothing is unreleased, and the last commit's
subject if the task fails. With --internal it only waits for processing and
sets the text, for builds that stay with internal testers. Reads APPLE_API_KEY_PATH, APPLE_API_KEY_ID and
APPLE_API_ISSUER_ID, as the archive does.

SBR_PLATFORMS (`ios`, `tvos` or `ios,tvos`) names the platforms just
uploaded, and it waits for a build of each: App Store Connect lists an upload
minutes after it finishes, so without it a build already listed for one
platform would be handed on alone.
"""

import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import jwt

API = "https://api.appstoreconnect.apple.com/v1"
GROUP = "open beta"
APPEAR = 15 * 60
PROCESS = 60 * 60
POLL = 30
# External testing states in which a build can join a group. A build's
# processing is VALID before it has a beta detail in one of these states, and
# a request to add it to a group in between fails with 404 NOT_FOUND.
READY = {
    "READY_FOR_BETA_SUBMISSION",
    "READY_FOR_BETA_TESTING",
    "IN_BETA_TESTING",
    "WAITING_FOR_BETA_REVIEW",
    "IN_BETA_REVIEW",
    "BETA_APPROVED",
}


def token() -> str:
    now = int(time.time())
    return jwt.encode(
        {
            "iss": os.environ["APPLE_API_ISSUER_ID"],
            "iat": now,
            "exp": now + 1200,
            "aud": "appstoreconnect-v1",
        },
        Path(os.environ["APPLE_API_KEY_PATH"]).read_text(),
        algorithm="ES256",
        headers={"kid": os.environ["APPLE_API_KEY_ID"]},
    )


def call(method: str, path: str, body: dict | None = None) -> dict:
    req = urllib.request.Request(
        API + path,
        method=method,
        data=json.dumps(body).encode() if body else None,
        headers={
            "Authorization": f"Bearer {token()}",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req) as r:
            text = r.read()
    except urllib.error.HTTPError as e:
        raise RuntimeError(
            f"{method} {path}: HTTP {e.code} {e.read().decode(errors='replace')}"
        ) from None
    return json.loads(text) if text else {}


def get(path: str, **query: str) -> list:
    return call("GET", f"{path}?{urllib.parse.urlencode(query)}")["data"]


def main() -> None:
    args = sys.argv[1:]
    internal = "--internal" in args
    args = [a for a in args if a != "--internal"]
    if not 1 <= len(args) <= 2:
        sys.exit(__doc__)
    build = args[0]
    if len(args) == 2:
        notes = args[1].strip()
    else:
        changelog = subprocess.run(
            ["mise", "run", "-q", "changelog", "--notes"],
            stdout=subprocess.PIPE,
            text=True,
        )
        notes = (
            changelog.stdout
            if changelog.returncode == 0
            else subprocess.check_output(["git", "log", "-1", "--format=%s"], text=True)
        ).strip()

    project = (Path(__file__).parent.parent / "App/project.yml").read_text()
    bundle = re.search(r"^ *SBR_BUNDLE_ID: *(\S+)", project, re.MULTILINE)[1]
    app = get("/apps", **{"filter[bundleId]": bundle})[0]["id"]
    group = next(
        g for g in get(f"/apps/{app}/betaGroups") if g["attributes"]["name"] == GROUP
    )["id"]
    locale = get(f"/apps/{app}/betaAppLocalizations")[0]["attributes"]["locale"]

    names = {"ios": "IOS", "tvos": "TV_OS"}
    wanted = set()
    for p in filter(None, os.environ.get("SBR_PLATFORMS", "").split(",")):
        if p not in names:
            sys.exit(f"SBR_PLATFORMS: {p!r} is not ios or tvos")
        wanted.add(names[p])

    start = time.monotonic()
    while True:
        query = {
            "filter[app]": app,
            "filter[version]": build,
            "include": "buildBetaDetail,preReleaseVersion",
        }
        found = call("GET", f"/builds?{urllib.parse.urlencode(query)}")
        builds = found["data"]
        external = {
            d["id"]: d["attributes"]["externalBuildState"]
            for d in found.get("included", [])
            if d["type"] == "buildBetaDetails"
        }
        versions = {
            d["id"]: d["attributes"]["platform"]
            for d in found.get("included", [])
            if d["type"] == "preReleaseVersions"
        }
        platforms = {
            b["id"]: versions.get(b["relationships"]["preReleaseVersion"]["data"]["id"])
            or call("GET", f"/builds/{b['id']}/preReleaseVersion")["data"][
                "attributes"
            ]["platform"]
            for b in builds
        }
        missing = wanted - set(platforms.values())
        states = {}
        for b in builds:
            detail = b["relationships"].get("buildBetaDetail", {}).get("data")
            states[b["id"]] = (
                b["attributes"]["processingState"],
                external.get(detail["id"]) if detail else None,
            )
        if any(
            p in ("FAILED", "INVALID") or e in ("PROCESSING_EXCEPTION", "EXPIRED")
            for p, e in states.values()
        ):
            sys.exit(f"build {build} cannot be tested: {states}")
        if (
            builds
            and not missing
            and all(
                p == "VALID" and (internal or e in READY) for p, e in states.values()
            )
        ):
            break
        waited = time.monotonic() - start
        if waited > (PROCESS if builds else APPEAR):
            sys.exit(
                f"build {build} not ready for external testing after {waited / 60:.0f} min: {states or 'not uploaded'}"
                + (f", nothing for {', '.join(sorted(missing))}" if missing else "")
            )
        time.sleep(POLL)

    for b in builds:
        platform = platforms[b["id"]]
        localizations = get(f"/builds/{b['id']}/betaBuildLocalizations")
        mine = next(
            (l for l in localizations if l["attributes"]["locale"] == locale), None
        )
        if mine:
            call(
                "PATCH",
                f"/betaBuildLocalizations/{mine['id']}",
                {
                    "data": {
                        "type": "betaBuildLocalizations",
                        "id": mine["id"],
                        "attributes": {"whatsNew": notes},
                    }
                },
            )
        else:
            call(
                "POST",
                "/betaBuildLocalizations",
                {
                    "data": {
                        "type": "betaBuildLocalizations",
                        "attributes": {"locale": locale, "whatsNew": notes},
                        "relationships": {
                            "build": {"data": {"type": "builds", "id": b["id"]}}
                        },
                    }
                },
            )
        if internal:
            print(f"{platform} {build}: What to Test set")
            continue
        call(
            "POST",
            f"/betaGroups/{group}/relationships/builds",
            {"data": [{"type": "builds", "id": b["id"]}]},
        )
        if call("GET", f"/builds/{b['id']}/betaAppReviewSubmission").get("data"):
            print(
                f"{platform} {build}: in {GROUP!r}, already submitted for beta review"
            )
            continue
        call(
            "POST",
            "/betaAppReviewSubmissions",
            {
                "data": {
                    "type": "betaAppReviewSubmissions",
                    "relationships": {
                        "build": {"data": {"type": "builds", "id": b["id"]}}
                    },
                }
            },
        )
        print(f"{platform} {build}: in {GROUP!r}, submitted for beta review")


if __name__ == "__main__":
    main()
