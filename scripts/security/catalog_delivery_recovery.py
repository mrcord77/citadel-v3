"""Verify that delivery state survives a PostgreSQL restore using the retained floor."""

def verify_delivery_floor(port, tenant, token, checkpoint, call, claim, ack, snapshot, restore, check):
    worker = "retained-delivery"
    for _ in range(100):
        item = claim(port, token, tenant, worker)
        if item["event"] is None:
            break
        ack(port, token, tenant, worker, item)
    else:
        raise AssertionError("delivery fixture did not drain")

    call(port, "POST", tenant + "/projects", token, {"id":"delivery-floor"}, "delivery-floor-create", expected=201)
    before_claim = snapshot("delivery-before-claim")
    floor_before = checkpoint.read_bytes()
    item = claim(port, token, tenant, worker, seconds=60)
    check("claim returns the provisioned event", item["event"]["operation_id"] == "delivery-floor-create")
    floor_claim = checkpoint.read_bytes()
    check("successful claim advances the independently retained generation", floor_claim != floor_before)
    between = snapshot("delivery-leased")
    ack(port, token, tenant, worker, item)
    floor_ack = checkpoint.read_bytes()
    check("acknowledgement advances the independently retained generation", floor_ack != floor_claim)
    acknowledged = snapshot("delivery-acknowledged")
    for stale in (before_claim, between):
        restore(stale)
        call(port, "POST", tenant + "/outbox/claim", token, {"worker_id":worker, "lease_seconds":30}, expected=503)
        ack(port, token, tenant, worker, item, expected=503)
        check("stale delivery snapshots cannot lower the floor", checkpoint.read_bytes() == floor_ack)

    restore(acknowledged)
    ack(port, token, tenant, worker, item)
    check("restored acknowledgement prevents redelivery", claim(port, token, tenant, worker)["event"] is None)
    check("empty polls and exact acknowledgement retries preserve the floor", checkpoint.read_bytes() == floor_ack)
