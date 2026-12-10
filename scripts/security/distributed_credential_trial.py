"""Functional decisions shared by local and multi-kernel credential rehearsals."""
import asyncio
import json


async def run(invoke, partition=None, reconnect=None):
    decisions = []

    async def step(name, node, command, status=None):
        response = await invoke(node, command)
        if status is not None:
            assert response["status"] == status, (name, response, status)
        decisions.append(dict(case=name, replica=node, **response))
        print("A5_CASE " + json.dumps(decisions[-1]), flush=True)
        return response

    async def read(name, node, index, token, status, require_missing=None):
        command = dict(action="read", index=index, token=token)
        if require_missing:
            command["require_missing"] = require_missing
        result = await step(name, node, command, status)
        assert result["exact"] == (status == 200), (name, result)

    await step("prepare", "first", dict(action="prepare"))
    for node in ("first", "second"):
        await step("start-" + node, node, dict(action="start"))
    boots = [(await invoke(node, dict(action="boot")))["boot_id"] for node in ("first", "second")]
    assert boots[0] != boots[1], "replicas must execute separate kernels"
    decisions.append(dict(case="separate-kernels", boot_ids=boots))

    await read("warm-a", "first", 0, "warmed", 200)
    await read("warm-b", "second", 1, "warmed", 200)
    await read("other-domain-a", "first", 2, "outsider", 400)
    await read("other-domain-b", "second", 3, "outsider", 400)
    await step("revoke-warmed", "first", dict(action="revoke", target="warmed"), 200)
    await read("revoked-denied-a", "first", 4, "warmed", 401)
    await read("revoked-denied-b", "second", 5, "warmed", 401)
    await read("surviving-reader", "second", 6, "reader", 200)
    await step("stop-b", "second", dict(action="stop"))
    await step("restart-b", "second", dict(action="start"))
    await read("revocation-after-restart", "second", 7, "warmed", 401)
    await read("survivor-after-restart", "second", 8, "reader", 200)

    work = [("first" if i % 2 == 0 else "second", dict(action="create", alias=f"concurrent-{i}"))
            for i in range(8)]
    results = await asyncio.gather(*(invoke(*item) for item in work))
    assert all(result["status"] == 201 for result in results), results
    ids = [result["body"]["key_id"] for result in results]
    assert len(set(ids)) == len(ids)
    for node in ("first", "second"):
        inventory = await step("concurrent-inventory-" + node, node, dict(action="inventory"), 200)
        entries = {entry["id"] for entry in inventory["body"] if entry["active"]}
        assert set(ids).issubset(entries), (node, entries, ids)
    decisions.append(dict(case="concurrent-create-no-lost-update", count=len(ids)))

    await step("block-credential-save", "first", dict(action="block-save"))
    try:
        await step("failed-save-refuses-ack", "first", dict(action="revoke", target="revoked-admin"), 503)
        await step("failed-save-still-denies-target", "second", dict(action="inventory", token="revoked-admin"), 401)
    finally:
        await step("unblock-credential-save", "first", dict(action="unblock-save"))
    await step("failed-save-retry-completes", "second",
               dict(action="revoke", target="revoked-admin", retained=True), 200)

    # Restoring the credential bytes must preserve the checkpoint's acknowledged denial.
    await step("restore-stale-authority", "first", dict(action="restore-authority"))
    await read("rollback-revocation-a", "first", 9, "warmed", 401)
    await read("rollback-revocation-b", "second", 10, "warmed", 401)
    await step("rollback-second-revocation", "second", dict(action="inventory", token="revoked-admin"), 401)
    await read("rollback-survivor-a", "first", 11, "reader", 200)
    await read("rollback-survivor-b", "second", 12, "reader", 200)
    await step("restart-after-rollback", "second", dict(action="stop"))
    await step("start-after-rollback", "second", dict(action="start"))
    await read("rollback-revocation-after-restart", "second", 13, "warmed", 401)
    await read("rollback-survivor-after-restart", "second", 14, "reader", 200)

    # These are independently unavailable authority directories, with the API still live.
    for name in ("credentials", "checkpoint", "journal"):
        hidden = await step("hide-" + name, "first", dict(action="hide", name=name))
        assert hidden["absent_after_hide"], hidden
        try:
            missing = "credentials" if name == "credentials" else None
            await read("outage-denies-a-" + name, "first", 15, "reader", 503, missing)
            await read("outage-denies-b-" + name, "second", 16, "reader", 503, missing)
            await step("outage-no-write-" + name, "second",
                 dict(action="create", alias="forbidden-outage-" + name), 503)
            if name == "checkpoint":
                await step("checkpoint-no-revoke-ack", "first", dict(action="revoke", target="reader"), 503)
            if name == "journal":
                await step("journal-outage-credential-revoke", "first",
                           dict(action="revoke", target="journal-reader"), 200)
        finally:
            restored = await step("show-" + name, "first", dict(action="show", name=name))
            assert restored["absent_before_restore"], restored
        await read("reconnect-exact-" + name, "second", 17 + ("credentials", "checkpoint", "journal").index(name),
             "reader", 200)
        if name == "journal":
            await read("journal-outage-revoke-retained", "second", 20, "journal-reader", 401)
    inventory = await step("outage-side-effects", "first", dict(action="inventory"), 200)
    names = {entry["name"] for entry in inventory["body"]}
    assert not any(name.startswith("forbidden-outage-") for name in names), names

    if partition is not None:
        assert reconnect is not None
        await partition("second")
        try:
            result = await step("partitioned-replica-unavailable", "second",
                                dict(action="read", index=22, token="reader"))
            assert result["status"] in (0, 503) and not result["exact"], result
            assert (await step("partitioned-api-stays-alive", "second", dict(action="process")))["alive"]
            await read("connected-replica-operates", "first", 23, "reader", 200)
            await step("revoke-during-partition", "first", dict(action="revoke", target="reader"), 200)
        finally:
            await reconnect("second")
        await read("rejoin-retains-revoke", "second", 24, "reader", 401)
        # Administrative access survives, so refusal is distinguishable from an unavailable service.
        await step("rejoin-admin-operates", "second", dict(action="inventory"), 200)
    else:
        decisions.append(dict(case="network-partition", decision="NOT_RUN"))

    print("A5_PASS " + json.dumps(dict(cases=len(decisions), boot_ids=boots,
                                      partition_tested=partition is not None)), flush=True)
    return decisions
