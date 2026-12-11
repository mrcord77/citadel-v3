//! Pinned NIST external pure FIPS 205 sigVer cases, including their original contexts.
#![cfg(feature = "slh-signing")]

#[test]
fn nist_external_pure_sha2_128s_verification() {
    use slh_dsa::{Sha2_128s, Signature, VerifyingKey};
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/slh-sha2-128s-pure-sigver.json")).unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 14);
    let mut valid = 0;
    for case in cases {
        let public = hex::decode(case["pk"].as_str().unwrap()).unwrap();
        let message = hex::decode(case["message"].as_str().unwrap()).unwrap();
        let context = hex::decode(case["context"].as_str().unwrap()).unwrap();
        let bytes = hex::decode(case["signature"].as_str().unwrap()).unwrap();
        let key = VerifyingKey::<Sha2_128s>::try_from(public.as_slice()).unwrap();
        let actual = Signature::<Sha2_128s>::try_from(bytes.as_slice()).is_ok_and(|signature| {
            key.try_verify_with_context(&message, &context, &signature)
                .is_ok()
        });
        assert_eq!(
            actual,
            case["expected_valid"].as_bool().unwrap(),
            "NIST tcId {}",
            case["tcId"]
        );
        valid += usize::from(actual);
    }
    assert_eq!(valid, 2);
}
