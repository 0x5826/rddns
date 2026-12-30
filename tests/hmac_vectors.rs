use rddns::core::hmac::{
    format_utc_date, format_utc_iso8601, hmac_sha1, hmac_sha256_hex, percent_encode_rfc3986,
    sha256_hex,
};
use rddns::providers::aliyun::sign_acs3;
use rddns::providers::tencent::sign_tc3;

/// Official Tencent Cloud TC3-HMAC-SHA256 documentation test vector:
/// https://cloud.tencent.com/document/api/213/30654
#[test]
fn tencent_tc3_official_vector() {
    let secret_id = "AKIDz8krbsJ5yKBZQpn74WFkmLPx3*******";
    let secret_key = "Gu5t9xGARNpq86cd98joQYCN3*******";
    let service = "cvm";
    let host = "cvm.tencentcloudapi.com";
    let action = "DescribeInstances";
    let content_type = "application/json; charset=utf-8";
    let payload = br#"{"Limit": 1, "Filters": [{"Values": ["\u672a\u547d\u540d"], "Name": "instance-name"}]}"#;
    let timestamp = 1_551_113_065u64;

    let sig = sign_tc3(
        service,
        host,
        action,
        content_type,
        payload,
        timestamp,
        secret_id,
        secret_key,
        false,
    );

    assert_eq!(sig.credential_scope, "2019-02-25/cvm/tc3_request");
    assert_eq!(sig.signed_headers, "content-type;host");
    assert_eq!(
        sig.signature,
        "2230eefd229f582d8b1b891af7107b91597240707d778ab3738f756258d7652c"
    );
    assert_eq!(
        sig.authorization,
        "TC3-HMAC-SHA256 Credential=AKIDz8krbsJ5yKBZQpn74WFkmLPx3*******/2019-02-25/cvm/tc3_request, SignedHeaders=content-type;host, Signature=2230eefd229f582d8b1b891af7107b91597240707d778ab3738f756258d7652c"
    );

    let sig_with_action = sign_tc3(
        service,
        host,
        action,
        content_type,
        payload,
        timestamp,
        secret_id,
        secret_key,
        true,
    );
    assert_eq!(
        sig_with_action.signed_headers,
        "content-type;host;x-tc-action"
    );
    assert_eq!(
        sig_with_action.signature,
        "be4f67d323c78ab9acb7395e43c0dbcf822a9cfac32fea2449a7bc7726b770a3"
    );
}

/// Official Aliyun ACS3-HMAC-SHA256 signing specification vector:
/// Verifies canonical query sorting, RFC3986 encoding, canonical headers,
/// string-to-sign, and final HMAC-SHA256 hex digest.
#[test]
fn aliyun_acs3_official_spec_vector() {
    let payload = b"";
    let content_sha256 = sha256_hex(payload);
    assert_eq!(
        content_sha256,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );

    let headers = [
        ("x-acs-version", "2015-01-09"),
        ("x-acs-action", "DescribeSubDomainRecords"),
        ("host", "alidns.aliyuncs.com"),
        ("x-acs-date", "2023-10-26T10:22:32Z"),
        ("x-acs-signature-nonce", "3156853299f313e23d1673dc12e1703d"),
        ("x-acs-content-sha256", content_sha256.as_str()),
    ];
    let query = [
        ("Type", "A"),
        ("SubDomain", "home.example.com"),
        ("DomainName", "example.com"),
    ];

    let sig = sign_acs3(
        "POST",
        "/",
        &query,
        &headers,
        payload,
        "LTAI5tTestAccessKeyId",
        "TestAccessKeySecret123456",
    );

    let expected_canonical = concat!(
        "POST\n",
        "/\n",
        "DomainName=example.com&SubDomain=home.example.com&Type=A\n",
        "host:alidns.aliyuncs.com\n",
        "x-acs-action:DescribeSubDomainRecords\n",
        "x-acs-content-sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n",
        "x-acs-date:2023-10-26T10:22:32Z\n",
        "x-acs-signature-nonce:3156853299f313e23d1673dc12e1703d\n",
        "x-acs-version:2015-01-09\n",
        "\n",
        "host;x-acs-action;x-acs-content-sha256;x-acs-date;x-acs-signature-nonce;x-acs-version\n",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(sig.canonical_request, expected_canonical);

    let expected_sts = format!(
        "ACS3-HMAC-SHA256\n{}",
        sha256_hex(expected_canonical.as_bytes())
    );
    assert_eq!(sig.string_to_sign, expected_sts);

    let expected_sig = hmac_sha256_hex(b"TestAccessKeySecret123456", expected_sts.as_bytes());
    assert_eq!(sig.signature, expected_sig);
    assert_eq!(
        sig.authorization,
        format!(
            "ACS3-HMAC-SHA256 Credential=LTAI5tTestAccessKeyId,SignedHeaders=host;x-acs-action;x-acs-content-sha256;x-acs-date;x-acs-signature-nonce;x-acs-version,Signature={}",
            expected_sig
        )
    );
}

#[test]
fn hmac_primitives_and_utc_formatting() {
    // RFC 4231 Test Case 2 (HMAC-SHA256)
    let mac = hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?");
    assert_eq!(
        mac,
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );

    // RFC 2202 Test Case 2 (HMAC-SHA1)
    let mac1 = hmac_sha1(b"Jefe", b"what do ya want for nothing?");
    let expected1 = [
        0xef, 0xfc, 0xdf, 0x6a, 0xe5, 0xeb, 0x2f, 0xa2, 0xd2, 0x74, 0x16, 0xd5, 0xf1, 0x84, 0xdf,
        0x9c, 0x25, 0x9a, 0x7c, 0x79,
    ];
    assert_eq!(mac1, expected1);

    // RFC 3986 encoding
    assert_eq!(
        percent_encode_rfc3986("a b~c_d-e.f/g+h*i"),
        "a%20b~c_d-e.f%2Fg%2Bh%2Ai"
    );

    // UTC date/time conversion (leap year + epoch + modern date)
    assert_eq!(format_utc_date(0), "1970-01-01");
    assert_eq!(format_utc_iso8601(1_551_113_065), "2019-02-25T16:44:25Z");
    assert_eq!(format_utc_iso8601(1_709_208_000), "2024-02-29T12:00:00Z");

    // Timezone offset parsing & formatting
    use rddns::core::hmac::{format_timestamp_with_tz, parse_timezone_offset};
    assert_eq!(
        format_timestamp_with_tz(1_735_512_000, "Asia/Shanghai"),
        "2024-12-30 06:40:00 +08:00"
    );
    assert_eq!(
        format_timestamp_with_tz(1_735_512_000, "UTC+8"),
        "2024-12-30 06:40:00 +08:00"
    );
    assert_eq!(
        format_timestamp_with_tz(1_735_512_000, "-05:00"),
        "2024-12-29 17:40:00 -05:00"
    );
    assert_eq!(
        format_timestamp_with_tz(1_735_512_000, "UTC"),
        "2024-12-29 22:40:00 UTC"
    );
    assert!(parse_timezone_offset("Invalid/Zone").is_err());
}
