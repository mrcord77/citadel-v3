use citadel_signer::{
    dsa,
    release_request::{self, Request, Target},
};

fn request() -> Request {
    Request {
        format: "citadel-release-request-v1".into(),
        deployment: "11".repeat(32),
        tenant: "customer-a".into(),
        object_id: "invoice-17".into(),
        revision: 9,
        source_sha256: "22".repeat(32),
        target_evidence: "api-reported".into(),
        candidate_sha256: None,
        operation: "record-migrate".into(),
        destination: "destination-key".into(),
        start: 100,
        end: 200,
        targets: [
            Target {
                witness: "33".repeat(32),
                version: format!("xwing-{}", "44".repeat(32)),
                sha256: "55".repeat(32),
            },
            Target {
                witness: "66".repeat(32),
                version: format!("hqc-1-v5.1-{}", "77".repeat(32)),
                sha256: "88".repeat(32),
            },
        ],
    }
}

#[test]
fn trusted_request_rejects_every_context_and_target_substitution() {
    let approved = request();
    let (_, seed) = dsa::generate_keypair().unwrap();
    let fields = [
        "deployment",
        "tenant",
        "object_id",
        "revision",
        "source_sha256",
        "operation",
        "destination",
        "start",
        "end",
    ];
    for field in fields {
        let mut value = serde_json::to_value(&approved).unwrap();
        value[field] = match field {
            "revision" => 10.into(),
            "start" => 101.into(),
            "end" => 201.into(),
            "deployment" | "source_sha256" => "99".repeat(32).into(),
            _ => "substituted".into(),
        };
        let altered: Request = serde_json::from_value(value).unwrap();
        assert!(
            release_request::sign(&approved, altered, seed.as_slice()).is_err(),
            "{field}"
        );
    }
    for i in 0..2 {
        for field in ["witness", "version", "sha256"] {
            let mut value = serde_json::to_value(&approved).unwrap();
            value["targets"][i][field] = if field == "version" {
                format!(
                    "{}{}",
                    if i == 0 { "xwing-" } else { "hqc-1-v5.1-" },
                    "99".repeat(32)
                )
                .into()
            } else {
                "99".repeat(32).into()
            };
            let altered: Request = serde_json::from_value(value).unwrap();
            assert!(release_request::sign(&approved, altered, seed.as_slice()).is_err());
        }
    }
}

#[test]
fn verified_receipts_bind_both_leases_and_context() {
    let request = request();
    let (pk1, sk1) = dsa::generate_keypair().unwrap();
    let (pk2, sk2) = dsa::generate_keypair().unwrap();
    let keys = [pk1.clone(), pk2];
    let receipts = [
        release_request::sign(&request, request.clone(), sk1.as_slice()).unwrap(),
        release_request::sign(&request, request.clone(), sk2.as_slice()).unwrap(),
    ];
    release_request::verify(&request, &receipts, &keys, 100).unwrap();
    release_request::verify(&request, &receipts, &keys, 199).unwrap();
    for now in [99, 200] {
        assert!(release_request::verify(&request, &receipts, &keys, now).is_err());
    }
    assert!(release_request::verify(&request, &receipts, &[pk1.clone(), pk1], 150).is_err());
    let mut altered = receipts.clone();
    altered[0].request.tenant = "other-customer".into();
    assert!(release_request::verify(&request, &altered, &keys, 150).is_err());
    let mut altered = receipts.clone();
    altered[0].lease_signatures.swap(0, 1);
    assert!(release_request::verify(&request, &altered, &keys, 150).is_err());
    let mut altered = receipts.clone();
    altered[1] = receipts[0].clone();
    assert!(release_request::verify(&request, &altered, &keys, 150).is_err());
}

#[test]
fn independent_evidence_is_bound_to_complete_request() {
    let mut approved = request();
    approved.target_evidence = "authenticated-candidate-components-v1".into();
    approved.candidate_sha256 = Some("99".repeat(32));
    let (_, seed) = dsa::generate_keypair().unwrap();
    release_request::sign(&approved, approved.clone(), seed.as_slice()).unwrap();
    let mut substituted = approved.clone();
    substituted.candidate_sha256 = Some("aa".repeat(32));
    assert!(release_request::sign(&approved, substituted, seed.as_slice()).is_err());
    let mut downgraded = approved.clone();
    downgraded.target_evidence = "api-reported".into();
    downgraded.candidate_sha256 = None;
    assert!(release_request::sign(&approved, downgraded, seed.as_slice()).is_err());
    approved.candidate_sha256 = None;
    assert!(approved.validate().is_err());
}

#[test]
fn legacy_v1_request_keeps_its_original_canonical_bytes() {
    let request = request();
    let canonical = serde_json::to_vec(&request).unwrap();
    let object: serde_json::Value = serde_json::from_slice(&canonical).unwrap();
    assert!(object.get("target_evidence").is_none());
    assert!(object.get("candidate_sha256").is_none());
    // This is the exact original typed struct field order, before evidence fields existed.
    let legacy = format!(
        "{{\"format\":\"{}\",\"deployment\":\"{}\",\"tenant\":\"{}\",\"object_id\":\"{}\",\"revision\":{},\"source_sha256\":\"{}\",\"operation\":\"{}\",\"destination\":\"{}\",\"start\":{},\"end\":{},\"targets\":{}}}",
        request.format, request.deployment, request.tenant, request.object_id, request.revision,
        request.source_sha256, request.operation, request.destination, request.start, request.end,
        serde_json::to_string(&request.targets).unwrap()
    );
    assert_eq!(canonical, legacy.as_bytes());
    let restored: Request = serde_json::from_str(&legacy).unwrap();
    assert_eq!(restored.target_evidence, "api-reported");
    assert_eq!(restored, request);
}
