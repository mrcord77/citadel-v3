"""Report observed native key usage and lifecycle warnings for one authorized ring."""
import argparse
import datetime as dt
import json
import os
import re
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, build_opener

from migrate_records_sqlite import NoRedirect


def ring_path(tenant, project, location, ring):
    parts = (tenant, project, location, ring)
    if any(not re.fullmatch(r"[A-Za-z0-9_-]+", part) for part in parts):
        raise ValueError("invalid resource identifier")
    return f"/api/v2/kms/tenants/{tenant}/projects/{project}/locations/{location}/key-rings/{ring}/keys"


def version_lifecycle(get, kid, primary, page_size, now):
    path = f"/api/v2/kms/keys/{kid}/versions"
    versions = []
    tokens = set()
    query = {"page_size": page_size}
    while True:
        page = get(path + "?" + urlencode(query))
        for item in page["versions"]:
            number = item["version"]
            if (item["key_id"] != kid or type(number) is not int or number < 1
                    or (versions and number <= versions[-1]["version"])
                    or item["current"] is not (number == primary)):
                raise ValueError("inconsistent version history; repeat the report")
            response = get(f"{path}/{number}/destruction")
            if response["key_id"] != kid or response["version"] != number:
                raise ValueError("destruction status belongs to a different version")
            record = {"version": number, "current": item["current"], "disabled": item["disabled"],
                      "purpose": item["inventory"]["purpose"], "algorithm": item["inventory"]["algorithm"],
                      "destruction": None, "alerts": []}
            job = response["destruction"]
            if job is not None:
                status = job["status"]
                if status not in {"awaiting_approval", "approved", "restored", "destroyed"}:
                    raise ValueError("unknown destruction status")
                deadline = dt.datetime.fromisoformat(job["destroy_at"].replace("Z", "+00:00"))
                record["destruction"] = {"status": status, "destroy_at": deadline.isoformat()}
                if status == "awaiting_approval":
                    record["alerts"].append("destruction-awaiting-approval")
                elif status == "approved" and deadline <= now:
                    record["alerts"].append("destruction-due")
            versions.append(record)
        token = page["next_page_token"]
        if token is None:
            if not any(row["current"] for row in versions):
                raise ValueError("primary absent from version history; repeat the report")
            return versions
        if not isinstance(token, str) or not token or token in tokens:
            raise ValueError("invalid or repeated version continuation")
        tokens.add(token)
        query["page_token"] = token


def report(get, path, max_age_days, *, page_size=50, now=None, include_rotation_schedules=False,
           include_version_lifecycle=False, include_signing_budgets=False):
    if max_age_days < 0 or not 1 <= page_size <= 100:
        raise ValueError("invalid age or page size")
    now = now or dt.datetime.now(dt.timezone.utc)
    token = None
    seen = set()
    used_tokens = set()
    rows = []
    while True:
        query = {"page_size": page_size}
        if token is not None:
            query["page_token"] = token
        page = get(path + "?" + urlencode(query))
        for resource in page["resources"]:
            key = resource["key"]
            kid, version = key["id"], key["version"]
            if resource["id"] != kid or kid in seen or not re.fullmatch(r"[0-9a-f]{32}", kid):
                raise ValueError("inconsistent ring member")
            seen.add(kid)
            current = get(f"/api/v2/kms/keys/{kid}/versions/{version}")
            if current["key_id"] != kid or current["version"] != version or not current["current"]:
                raise ValueError("key changed during inventory; repeat the report")
            created = dt.datetime.fromisoformat(current["created_at"].replace("Z", "+00:00"))
            age = int((now - created).total_seconds() // 86400)
            flags = []
            if age < 0:
                flags.append("version-created-after-observation")
            if age >= max_age_days:
                flags.append("rotation-age-threshold")
            if current["disabled"]:
                flags.append("primary-disabled")
            if key["state"].lower() != "active":
                flags.append("key-inactive")
            rows.append(dict(key_id=kid, primary_version=version, state=key["state"], usage_count=key["usage_count"],
                             age_days=age, purpose=current["inventory"]["purpose"],
                             algorithm=current["inventory"]["algorithm"], alerts=flags))
            if include_signing_budgets:
                rows[-1]["observed_usage_count"]=key["usage_count"]
                rows[-1]["signing_budget"]=None
                if current["inventory"]["purpose"]=="asymmetric-sign":
                    budget=get(f"/api/v2/kms/keys/{kid}/signing-budget")
                    if budget["key_id"]!=kid or budget["observed_count"]!=key["usage_count"]:
                        raise ValueError("key usage changed during budget inventory; repeat the report")
                    rows[-1]["signing_budget"]=budget
                    if budget["budget_exhausted"] is True:flags.append("signing-budget-exhausted")
                    retained=budget["authority"].get("charged")
                    if retained is not None and retained!=budget["observed_count"]:
                        flags.append("observed-count-differs-from-retained-charge")
            if include_version_lifecycle:
                rows[-1]["versions"] = version_lifecycle(get, kid, version, page_size, now)
            if include_rotation_schedules:
                record = get(f"/api/v2/kms/keys/{kid}/rotation-schedule")
                if record["key_id"] != kid:
                    raise ValueError("rotation schedule belongs to a different key")
                schedule = record["schedule"]
                if schedule is None:
                    rows[-1]["rotation_schedule"] = None
                else:
                    status = schedule["status"]
                    if status not in {"pending", "completed", "blocked", "cancelled"}:
                        raise ValueError("unknown rotation schedule status")
                    deadline = dt.datetime.fromisoformat(schedule["rotate_at"].replace("Z", "+00:00"))
                    rows[-1]["rotation_schedule"] = {"status": status, "rotate_at": deadline.isoformat()}
                    if status == "blocked":
                        flags.append("rotation-blocked")
                    elif status == "pending" and deadline <= now:
                        flags.append("rotation-due")
        token = page["next_page_token"]
        if token is None:
            return dict(ring=path, observed_at=now.isoformat(), rotation_age_threshold_days=max_age_days, keys=rows)
        if not isinstance(token,str) or not token or token in used_tokens:
            raise ValueError("invalid or repeated continuation")
        used_tokens.add(token)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("tenant","project","location","ring"):
        parser.add_argument(field)
    parser.add_argument("--max-age-days", required=True, type=int)
    parser.add_argument("--include-rotation-schedules", action="store_true",
                        help="read the scheduled-rotation endpoint for each key and flag due or blocked jobs")
    parser.add_argument("--include-version-lifecycle", action="store_true",
                        help="read each listed version's algorithm, disabled state and destruction status")
    parser.add_argument("--include-signing-budgets",action="store_true",help="read separately labeled observed and retained signing charges/ceilings")
    args = parser.parse_args()
    origin = os.environ["CITADEL_API_URL"].rstrip("/")
    url = urlsplit(origin)
    if url.scheme != "https" or not url.hostname or url.username is not None or url.password is not None or url.path or url.query or url.fragment:
        parser.error("CITADEL_API_URL must be an HTTPS origin")
    client = build_opener(NoRedirect)
    def read(path):
        req = Request(origin + path, headers={"Authorization":"Bearer " + os.environ["CITADEL_API_KEY"]})
        with client.open(req,timeout=30) as response:
            return json.load(response)
    print(json.dumps(report(read, ring_path(args.tenant,args.project,args.location,args.ring), args.max_age_days,
                            include_rotation_schedules=args.include_rotation_schedules,
                            include_version_lifecycle=args.include_version_lifecycle,
                            include_signing_budgets=args.include_signing_budgets),indent=2))
