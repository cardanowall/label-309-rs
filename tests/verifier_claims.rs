//! The claims of a record: the content of an item and the leaves list of a
//! Merkle commitment, walked over the URIs the record lists and the gateways
//! of the run.
//!
//! Every case runs the whole verifier over a record body and a scripted
//! network, and asserts on the verdict, the entry of the claim, the issues
//! and the requests that were made.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use cardanowall::merkle::{encode_leaves_list, merkle_root};
use cardanowall::poe_standard::{ItemEntry, MerkleCommit, PoeRecord};
use cardanowall::verifier::fetch::{HttpPurpose, Limit};
use cardanowall::verifier::{
    verify_resolved, verify_tx, ContentCheck, Verdict, VerifyReport, VerifyResolvedInput,
    VerifyTxInput,
};
use serde_json::json;

use common::chain::{
    ar, at_gateway, at_ipfs, body_of, ipfs_uri, issue_lines, item_of, koios_serving, permutations,
    raw_cid, record_of, record_with_merkle, resolved_input, tx_carrying, txid, GATEWAY, IPFS,
    KOIOS,
};
use common::net::{BreaksOff, Net, Reply};

const CONTENT: &[u8] = b"the content the record commits to";
const OTHER: &[u8] = b"some other bytes";

fn item_with(uris: &[String]) -> PoeRecord {
    record_of(vec![item_of(CONTENT, uris)])
}

fn routes(served: &[(String, &[u8])]) -> Net {
    Net::of(
        served
            .iter()
            .map(|(url, body)| (url.clone(), Reply::ok(body)))
            .collect(),
    )
}

/// A run over `record` against `net`, with one Arweave and one IPFS gateway
/// unless `adjust` names others.
fn run(
    record: &PoeRecord,
    net: &Net,
    adjust: impl FnOnce(&mut VerifyResolvedInput<'_>),
) -> VerifyReport {
    let mut input = resolved_input(record);
    input.ipfs_gateway_chain = Some(vec![IPFS.to_string()]);
    input.fetch_outbound = Some(net);
    adjust(&mut input);
    verify_resolved(&input).expect("a report")
}

fn checks(report: &VerifyReport) -> Vec<ContentCheck> {
    report.items.iter().map(|item| item.content_check).collect()
}

fn merkle_checks(report: &VerifyReport) -> Vec<ContentCheck> {
    report
        .merkle
        .iter()
        .map(|entry| entry.content_check)
        .collect()
}

// ---------------------------------------------------------------------------
// Item content
// ---------------------------------------------------------------------------

#[test]
fn bytes_verified_against_their_address_that_do_not_match_condemn_the_record() {
    let net = routes(&[(at_ipfs(OTHER), OTHER)]);
    let report = run(&item_with(&[ipfs_uri(OTHER)]), &net, |_| {});
    assert_eq!(report.verdict, Verdict::Failed);
    assert_eq!(checks(&report), [ContentCheck::Mismatched]);
    assert_eq!(
        issue_lines(&report),
        ["URI_INTEGRITY_MISMATCH error items.0"]
    );
}

#[test]
fn bytes_that_cannot_be_attributed_speak_against_the_gateway_and_the_claim_stays_open() {
    let net = routes(&[(at_gateway('a'), OTHER)]);
    let report = run(&item_with(&[ar('a')]), &net, |_| {});
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(checks(&report), [ContentCheck::NotChecked]);
    assert_eq!(
        issue_lines(&report),
        [
            "CONTENT_UNAVAILABLE error items.0",
            "URI_PROVIDER_INTEGRITY_MISMATCH warning items.0.uris.0",
        ]
    );
}

#[test]
fn a_gateway_that_serves_other_bytes_for_a_content_address_is_the_one_at_fault() {
    let net = routes(&[(at_ipfs(CONTENT), OTHER)]);
    let report = run(&item_with(&[ipfs_uri(CONTENT)]), &net, |_| {});
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(
        issue_lines(&report),
        [
            "CONTENT_UNAVAILABLE error items.0",
            "URI_PROVIDER_INTEGRITY_MISMATCH warning items.0.uris.0",
        ]
    );
}

#[test]
fn gateways_that_do_not_answer_leave_the_claim_unchecked() {
    let net = Net::silent();
    let report = run(&item_with(&[ar('a')]), &net, |input| {
        input.arweave_gateway_chain = Some(vec![
            "https://one.example".to_string(),
            "https://two.example".to_string(),
        ]);
    });
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(
        issue_lines(&report),
        [
            "CONTENT_UNAVAILABLE error items.0",
            "URI_FETCH_FAILED warning items.0.uris.0",
            "URI_FETCH_FAILED warning items.0.uris.0",
        ]
    );
}

#[test]
fn an_address_is_asked_once_however_often_the_record_lists_it() {
    let net = routes(&[(at_gateway('a'), OTHER)]);
    run(&item_with(&[ar('a'), ar('a')]), &net, |_| {});
    assert_eq!(net.urls(), [at_gateway('a')]);
}

#[test]
fn with_fetching_off_a_claim_is_not_looked_at_and_nothing_is_said_about_it() {
    let net = routes(&[(at_gateway('a'), CONTENT)]);
    let report = run(&item_with(&[ar('a')]), &net, |input| {
        input.fetch_content = false;
    });
    assert_eq!(report.verdict, Verdict::Valid);
    assert_eq!(checks(&report), [ContentCheck::NotChecked]);
    assert!(report.issues.is_empty());
    assert!(net.urls().is_empty());
}

#[test]
fn every_digest_the_item_names_is_computed_and_one_that_differs_is_a_mismatch() {
    use cardanowall::hash::{blake2b256, sha256};
    let both = |blake: Vec<u8>| {
        record_of(vec![ItemEntry {
            hashes: vec![
                ("blake2b-256".to_string(), blake),
                ("sha2-256".to_string(), sha256(CONTENT).to_vec()),
            ],
            uris: Some(vec![ipfs_uri(CONTENT)]),
            enc: None,
        }])
    };
    let net = routes(&[(at_ipfs(CONTENT), CONTENT)]);
    let agreed = run(&both(blake2b256(CONTENT).to_vec()), &net, |_| {});
    assert_eq!(agreed.verdict, Verdict::Valid);
    assert_eq!(checks(&agreed), [ContentCheck::Checked]);

    // The bytes are at their address, so the digest that differs is the
    // record's own fault.
    let differs = run(&both(vec![0x5a; 32]), &net, |_| {});
    assert_eq!(differs.verdict, Verdict::Failed);
    assert_eq!(checks(&differs), [ContentCheck::Mismatched]);
    assert_eq!(
        issue_lines(&differs),
        ["URI_INTEGRITY_MISMATCH error items.0"]
    );
}

// ---------------------------------------------------------------------------
// A fetch that is cut at the byte ceiling
// ---------------------------------------------------------------------------

const TOO_LARGE: [u8; 64] = [0; 64];

fn ceiling_48(input: &mut VerifyResolvedInput<'_>) {
    input.limits.max_fetch_bytes = Some(48);
}

#[test]
fn a_cut_fetch_is_one_more_failed_attempt_once_another_source_satisfied_the_claim() {
    for uris in permutations(&[ar('a'), ar('b')]) {
        let net = routes(&[(at_gateway('a'), &TOO_LARGE), (at_gateway('b'), CONTENT)]);
        let report = run(&item_with(&uris), &net, ceiling_48);
        assert_eq!(report.verdict, Verdict::Valid);
        assert_eq!(checks(&report), [ContentCheck::Checked]);
        let expected: &[&str] = if uris[0] == ar('a') {
            &["URI_FETCH_FAILED warning items.0.uris.0"]
        } else {
            &[]
        };
        assert_eq!(issue_lines(&report), expected);
    }
}

#[test]
fn a_cut_fetch_is_an_error_at_its_uri_when_it_leaves_the_claim_open_once_for_each_gateway() {
    let net = Net::new(|_| Reply::ok(TOO_LARGE));
    let report = run(&item_with(&[ar('a')]), &net, |input| {
        ceiling_48(input);
        input.arweave_gateway_chain = Some(vec![
            "https://one.example".to_string(),
            "https://two.example".to_string(),
        ]);
    });
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(checks(&report), [ContentCheck::NotChecked]);
    assert_eq!(
        issue_lines(&report),
        [
            "CONTENT_UNAVAILABLE error items.0",
            "CONTENT_FETCH_LIMIT_EXCEEDED error items.0.uris.0",
            "CONTENT_FETCH_LIMIT_EXCEEDED error items.0.uris.0",
        ]
    );
    let messages: Vec<&str> = report.issues[1..]
        .iter()
        .map(|issue| issue.message.as_str())
        .collect();
    let uri = ar('a');
    assert_eq!(
        messages,
        [
            format!("the fetch of \"{uri}\" from https://one.example was aborted at the 48-byte ceiling (limits.max_fetch_bytes)"),
            format!("the fetch of \"{uri}\" from https://two.example was aborted at the 48-byte ceiling (limits.max_fetch_bytes)"),
        ]
    );
    // Each answer announced more than the ceiling, so nothing of it was read.
    assert_eq!(
        report
            .audit_trail
            .iter()
            .map(|call| call.bytes)
            .collect::<Vec<_>>(),
        [0, 0]
    );
}

#[test]
fn a_cut_fetch_is_an_error_beside_copies_that_prove_nothing_whichever_comes_first() {
    for uris in permutations(&[ar('a'), ar('b')]) {
        let net = routes(&[(at_gateway('a'), &TOO_LARGE), (at_gateway('b'), OTHER)]);
        let report = run(&item_with(&uris), &net, ceiling_48);
        assert_eq!(report.verdict, Verdict::Unverifiable);
        let cut = uris.iter().position(|uri| *uri == ar('a')).expect("listed");
        let wrong = 1 - cut;
        let mut at_uri = vec![String::new(); 2];
        at_uri[cut] = format!("CONTENT_FETCH_LIMIT_EXCEEDED error items.0.uris.{cut}");
        at_uri[wrong] = format!("URI_PROVIDER_INTEGRITY_MISMATCH warning items.0.uris.{wrong}");
        let mut expected = vec!["CONTENT_UNAVAILABLE error items.0".to_string()];
        expected.extend(at_uri);
        assert_eq!(issue_lines(&report), expected);
    }
}

#[test]
fn a_cut_fetch_does_not_stand_as_an_error_beside_a_record_that_is_condemned() {
    for uris in permutations(&[ar('a'), ipfs_uri(OTHER)]) {
        let net = routes(&[(at_gateway('a'), &TOO_LARGE), (at_ipfs(OTHER), OTHER)]);
        let report = run(&item_with(&uris), &net, ceiling_48);
        assert_eq!(report.verdict, Verdict::Failed);
        let mut expected = vec!["URI_INTEGRITY_MISMATCH error items.0".to_string()];
        if uris[0] == ar('a') {
            expected.push("URI_FETCH_FAILED warning items.0.uris.0".to_string());
        }
        assert_eq!(issue_lines(&report), expected);
    }
}

// ---------------------------------------------------------------------------
// Limits of the whole run
// ---------------------------------------------------------------------------

fn two_items() -> PoeRecord {
    record_of(vec![
        item_of(CONTENT, &[ar('a')]),
        item_of(CONTENT, &[ar('b')]),
    ])
}

#[test]
fn once_the_attempts_are_used_up_every_later_claim_ends_on_the_limit_without_a_request() {
    let net = routes(&[(at_gateway('a'), CONTENT), (at_gateway('b'), CONTENT)]);
    let report = run(&two_items(), &net, |input| {
        input.limits.max_fetch_attempts = Limit::At(1);
    });
    assert_eq!(net.urls(), [at_gateway('a')]);
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(
        checks(&report),
        [ContentCheck::Checked, ContentCheck::NotChecked]
    );
    assert_eq!(
        issue_lines(&report),
        ["CONTENT_FETCH_LIMIT_EXCEEDED error items.1"]
    );
}

#[test]
fn the_bytes_of_all_fetches_together_are_limited_too() {
    let net = routes(&[(at_gateway('a'), CONTENT), (at_gateway('b'), CONTENT)]);
    let report = run(&two_items(), &net, |input| {
        input.limits.max_fetch_bytes = Some(CONTENT.len() as u64);
        input.limits.max_total_fetch_bytes = Limit::At(CONTENT.len() as u64 + 1);
    });
    assert_eq!(
        checks(&report),
        [ContentCheck::Checked, ContentCheck::NotChecked]
    );
    assert_eq!(
        issue_lines(&report),
        ["CONTENT_FETCH_LIMIT_EXCEEDED error items.1"]
    );
}

/// A gateway that sends nearly a whole ceiling and breaks off costs the run
/// what it sent, however many addresses the record lists: without that, a
/// record of many URIs would have the verifier read many ceilings.
#[test]
fn the_bytes_of_a_download_that_breaks_off_count_towards_the_limit_of_the_run() {
    const CEILING: u64 = 1024;
    const SENT: u64 = CEILING - 1;
    let uris: Vec<String> = ('a'..='t').map(ar).collect();
    let net = Net::new(|_| Reply::stream(None, || Box::new(BreaksOff::after(SENT))));
    let report = run(&item_with(&uris), &net, |input| {
        input.limits.max_fetch_bytes = Some(CEILING);
        input.limits.max_total_fetch_bytes = Limit::At(4 * CEILING);
    });

    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(checks(&report), [ContentCheck::NotChecked]);
    // Four broken downloads fit under the limit of the run, the fifth is cut
    // where the limit is reached, and nobody is asked after that.
    let read: Vec<u64> = report.audit_trail.iter().map(|call| call.bytes).collect();
    assert_eq!(read[..4], [SENT; 4]);
    assert_eq!(net.urls().len(), 5, "{:?}", net.urls());
    assert!(
        read.iter().sum::<u64>() <= 4 * CEILING + 1,
        "the run read {} bytes under a limit of {}",
        read.iter().sum::<u64>(),
        4 * CEILING
    );
    // Every broken download stands in the audit trail with what it sent and
    // without a status of its own making.
    assert!(report
        .audit_trail
        .iter()
        .all(|call| call.purpose == HttpPurpose::Arweave));
    let lines = issue_lines(&report);
    assert_eq!(lines[0], "CONTENT_FETCH_LIMIT_EXCEEDED error items.0");
    assert_eq!(
        lines[1..5],
        [
            "URI_FETCH_FAILED warning items.0.uris.0",
            "URI_FETCH_FAILED warning items.0.uris.1",
            "URI_FETCH_FAILED warning items.0.uris.2",
            "URI_FETCH_FAILED warning items.0.uris.3",
        ]
    );
}

// ---------------------------------------------------------------------------
// Sources this run declines
// ---------------------------------------------------------------------------

#[test]
fn an_ipfs_address_without_an_ipfs_gateway_is_reported_when_it_leaves_the_claim_open() {
    let net = Net::silent();
    let report = run(&item_with(&[ipfs_uri(CONTENT)]), &net, |input| {
        input.ipfs_gateway_chain = Some(Vec::new());
    });
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(
        issue_lines(&report),
        [
            "CONTENT_UNAVAILABLE error items.0",
            "URI_TARGET_FORBIDDEN error items.0.uris.0",
        ]
    );
}

#[test]
fn a_declined_source_is_of_no_interest_once_another_satisfies_the_claim_wherever_it_stands() {
    for uris in permutations(&[ar('a'), ipfs_uri(CONTENT)]) {
        let net = routes(&[(at_gateway('a'), CONTENT)]);
        let report = run(&item_with(&uris), &net, |input| {
            input.ipfs_gateway_chain = Some(Vec::new());
        });
        assert_eq!(report.verdict, Verdict::Valid);
        assert!(report.issues.is_empty(), "{:?}", issue_lines(&report));
    }
}

#[test]
fn a_path_a_gateway_could_resolve_outside_the_content_is_never_requested() {
    let net = Net::new(|_| Reply::ok(CONTENT));
    let uri = format!("{}/a/../../b", ipfs_uri(CONTENT));
    let report = run(&item_with(&[uri]), &net, |_| {});
    assert!(net.urls().is_empty());
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert!(issue_lines(&report).contains(&"URI_TARGET_FORBIDDEN error items.0.uris.0".to_string()));
}

/// The validator refuses such a URI in a record, so a whole run never walks
/// one. The planning of sources is used on its own too, and declines it by
/// the same parser.
#[test]
fn an_ipfs_address_whose_cid_a_record_may_not_carry_is_declined() {
    use cardanowall::verifier::{plan_sources, Gateways};
    let gateways = Gateways {
        arweave: vec![GATEWAY.to_string()],
        ipfs: vec![IPFS.to_string()],
    };
    // A CIDv1 under the identity hash, a CID of two characters, and beside
    // them one a record may carry.
    let uris = [
        "ipfs://bafkqaaa".to_string(),
        "ipfs://Qm".to_string(),
        ipfs_uri(CONTENT),
    ];
    let plan = plan_sources(&uris, &gateways);
    let declined: Vec<(usize, &str)> = plan
        .declined
        .iter()
        .map(|declined| (declined.uri_index, declined.why))
        .collect();
    assert_eq!(
        declined,
        [
            (0, "it names no CID a record may carry"),
            (1, "it names no CID a record may carry"),
        ]
    );
    assert_eq!(plan.sources.len(), 1);
    assert_eq!(plan.sources[0].uri_index, 2);
    assert_eq!(plan.sources[0].requests[0].url, at_ipfs(CONTENT));
}

// ---------------------------------------------------------------------------
// The deny list
// ---------------------------------------------------------------------------

#[test]
fn a_denied_explorer_is_reported_wherever_it_stands_in_the_chain() {
    let record = item_with(&[ar('a')]);
    let (tx_hash, tx) = tx_carrying(&body_of(&record), &[]);
    let chain = [
        "https://denied.example/api/v1".to_string(),
        "https://good.example".to_string(),
    ];
    for order in permutations(&chain) {
        let net = Net::of(koios_serving("https://good.example", &tx_hash, &tx, 50));
        let mut input = VerifyTxInput::new(&tx_hash);
        input.cardano_gateway_chain = Some(order);
        input.deny_hosts = Some(vec!["denied.example".to_string()]);
        input.fetch_outbound = Some(&net);
        let report = verify_tx(&input).expect("a report");
        assert_eq!(report.verdict, Verdict::Failed);
        assert_eq!(
            issue_lines(&report),
            ["SERVICE_INDEPENDENCE_VIOLATION error "]
        );
        assert!(net.urls().iter().all(|url| !url.contains("denied.example")));
    }
}

#[test]
fn a_denied_gateway_is_reported_wherever_it_stands_and_the_claim_is_still_checked_elsewhere() {
    let denied_url = format!("https://denied.example/{}", txid('a'));
    for chain in permutations(&["https://denied.example".to_string(), GATEWAY.to_string()]) {
        let net = routes(&[(at_gateway('a'), CONTENT), (denied_url.clone(), CONTENT)]);
        let report = run(&item_with(&[ar('a')]), &net, |input| {
            input.arweave_gateway_chain = Some(chain);
            input.deny_hosts = Some(vec!["denied.example".to_string()]);
        });
        assert_eq!(net.urls(), [at_gateway('a')]);
        assert_eq!(report.verdict, Verdict::Failed);
        assert_eq!(checks(&report), [ContentCheck::Checked]);
        assert_eq!(
            issue_lines(&report),
            ["SERVICE_INDEPENDENCE_VIOLATION error items.0.uris.0"]
        );
        let refused: Vec<_> = report
            .audit_trail
            .iter()
            .filter(|call| call.status.is_none())
            .map(|call| (call.url.clone(), call.purpose))
            .collect();
        assert_eq!(refused, [(denied_url.clone(), HttpPurpose::Arweave)]);
    }
}

// ---------------------------------------------------------------------------
// The verdict does not depend on order
// ---------------------------------------------------------------------------

/// What a run decided: the verdict, the entries of the claims and the codes
/// of the errors.
fn decided(report: &VerifyReport) -> String {
    let errors: Vec<&str> = report
        .issues
        .iter()
        .filter(|issue| issue.severity == cardanowall::poe_standard::Severity::Error)
        .map(|issue| issue.code.code())
        .collect();
    format!(
        "{} {:?} {:?} {:?}",
        report.verdict.as_str(),
        checks(report),
        merkle_checks(report),
        errors
    )
}

#[test]
fn the_order_of_the_uris_does_not_decide_when_one_satisfies_the_claim_beside_sources_that_fail() {
    let mut seen = BTreeSet::new();
    for uris in permutations(&[ar('a'), ar('b'), ipfs_uri(CONTENT)]) {
        let net = routes(&[(at_gateway('a'), CONTENT), (at_gateway('b'), OTHER)]);
        seen.insert(decided(&run(&item_with(&uris), &net, |_| {})));
    }
    assert_eq!(
        seen.into_iter().collect::<Vec<_>>(),
        ["valid [Checked] [] []"]
    );
}

#[test]
fn the_order_of_the_uris_does_not_decide_when_one_of_them_provably_names_other_content() {
    let mut seen = BTreeSet::new();
    for uris in permutations(&[ar('a'), ar('b'), ipfs_uri(OTHER)]) {
        let net = routes(&[(at_gateway('a'), CONTENT), (at_ipfs(OTHER), OTHER)]);
        seen.insert(decided(&run(&item_with(&uris), &net, |_| {})));
    }
    assert_eq!(
        seen.into_iter().collect::<Vec<_>>(),
        ["failed [Mismatched] [] [\"URI_INTEGRITY_MISMATCH\"]"]
    );
}

#[test]
fn the_order_of_the_gateways_does_not_decide() {
    let gateways = [
        "https://good.example".to_string(),
        "https://wrong.example".to_string(),
        "https://down.example".to_string(),
    ];
    for chain in permutations(&gateways) {
        let net = routes(&[
            (format!("https://good.example/{}", txid('a')), CONTENT),
            (format!("https://wrong.example/{}", txid('a')), OTHER),
        ]);
        let report = run(&item_with(&[ar('a')]), &net, |input| {
            input.arweave_gateway_chain = Some(chain);
        });
        assert_eq!(decided(&report), "valid [Checked] [] []");
    }
}

/// One gateway serves the content of the record for an address that names
/// something else, and one serves what the address names: the address is
/// what condemns the record, whichever gateway is asked first.
#[test]
fn the_order_of_the_gateways_of_an_address_that_names_other_bytes_does_not_decide() {
    let cid = raw_cid(OTHER);
    let chain = [
        "https://kind.example".to_string(),
        "https://exact.example".to_string(),
    ];
    for order in permutations(&chain) {
        let net = routes(&[
            (format!("https://kind.example/ipfs/{cid}"), CONTENT),
            (format!("https://exact.example/ipfs/{cid}"), OTHER),
        ]);
        let report = run(&item_with(&[ipfs_uri(OTHER)]), &net, |input| {
            input.ipfs_gateway_chain = Some(order);
        });
        assert_eq!(
            decided(&report),
            "failed [Mismatched] [] [\"URI_INTEGRITY_MISMATCH\"]"
        );
    }
}

#[test]
fn the_order_of_the_explorers_does_not_decide() {
    let record = record_of(vec![item_of(CONTENT, &[])]);
    let other = record_of(vec![item_of(OTHER, &[])]);
    let (tx_hash, tx) = tx_carrying(&body_of(&record), &[]);
    let (_, other_tx) = tx_carrying(&body_of(&other), &[]);
    let (serves, lies, unaware, down) = (
        "https://serves.example",
        "https://lies.example",
        "https://unaware.example",
        "https://down.example",
    );

    let outcomes = |chain: &[&str]| -> BTreeSet<String> {
        let chain: Vec<String> = chain.iter().map(|base| (*base).to_string()).collect();
        permutations(&chain)
            .into_iter()
            .map(|order| {
                let mut served = koios_serving(serves, &tx_hash, &tx, 50);
                served.extend(koios_serving(lies, &tx_hash, &other_tx, 50));
                let net = Net::new(move |asked| {
                    if asked.url.starts_with(unaware) {
                        return Reply::json(&json!([]));
                    }
                    if asked.url.starts_with(down) {
                        return Reply::Body(503, Vec::new());
                    }
                    served
                        .iter()
                        .find(|(url, _)| *url == asked.url)
                        .map_or_else(Reply::fail, |(_, reply)| reply.clone())
                });
                let mut input = VerifyTxInput::new(&tx_hash);
                input.cardano_gateway_chain = Some(order);
                input.fetch_outbound = Some(&net);
                let report = verify_tx(&input).expect("a report");
                let mut line = vec![report.verdict.as_str().to_string()];
                line.extend(report.issues.iter().map(|i| i.code.code().to_string()));
                line.join(" ")
            })
            .collect()
    };
    let only = |line: &str| BTreeSet::from([line.to_string()]);

    assert_eq!(outcomes(&[serves, lies, unaware, down]), only("valid"));
    assert_eq!(
        outcomes(&[lies, unaware, down]),
        only("unverifiable TX_INTEGRITY_MISMATCH")
    );
    assert_eq!(
        outcomes(&[unaware, down]),
        only("unverifiable TX_NOT_FOUND")
    );
    assert_eq!(outcomes(&[down]), only("unverifiable PROVIDER_UNAVAILABLE"));
}

// ---------------------------------------------------------------------------
// Merkle commitments
// ---------------------------------------------------------------------------

fn leaves() -> Vec<[u8; 32]> {
    vec![[1; 32], [2; 32], [3; 32]]
}

fn leaves_document(leaves: &[[u8; 32]]) -> Vec<u8> {
    let root = merkle_root(leaves).expect("a root");
    encode_leaves_list(leaves, &root, None).expect("a leaves list")
}

fn commit(uris: &[String]) -> MerkleCommit {
    MerkleCommit {
        alg: "rfc9162-sha256".to_string(),
        root: merkle_root(&leaves()).expect("a root").to_vec(),
        leaf_count: 3,
        uris: (!uris.is_empty()).then(|| uris.to_vec()),
    }
}

fn merkle_only(commit: MerkleCommit) -> PoeRecord {
    record_with_merkle(Vec::new(), vec![commit])
}

fn supplied(leaves: Vec<(usize, Vec<u8>)>) -> impl FnOnce(&mut VerifyResolvedInput<'_>) {
    move |input| input.merkle_leaves = Some(leaves.into_iter().collect::<BTreeMap<_, _>>())
}

#[test]
fn a_supplied_leaves_list_that_folds_to_the_root_on_chain_is_checked() {
    let net = Net::silent();
    let report = run(
        &merkle_only(commit(&[])),
        &net,
        supplied(vec![(0, leaves_document(&leaves()))]),
    );
    assert_eq!(report.verdict, Verdict::Valid);
    assert_eq!(merkle_checks(&report), [ContentCheck::Checked]);
    assert!(net.urls().is_empty());
}

#[test]
fn a_fetched_leaves_list_is_checked_too() {
    let document = leaves_document(&leaves());
    let net = routes(&[(at_gateway('a'), &document)]);
    let report = run(&merkle_only(commit(&[ar('a')])), &net, |_| {});
    assert_eq!(report.verdict, Verdict::Valid);
    assert_eq!(merkle_checks(&report), [ContentCheck::Checked]);
}

#[test]
fn a_supplied_list_for_other_leaves_condemns_the_record() {
    let others = vec![[7u8; 32], [8; 32], [9; 32]];
    let report = run(
        &merkle_only(commit(&[])),
        &Net::silent(),
        supplied(vec![(0, leaves_document(&others))]),
    );
    assert_eq!(report.verdict, Verdict::Failed);
    assert_eq!(merkle_checks(&report), [ContentCheck::Mismatched]);
    assert_eq!(
        issue_lines(&report),
        ["MERKLE_ROOT_MISMATCH error merkle.0"]
    );
}

#[test]
fn the_number_of_leaves_is_compared_with_the_chain_before_the_root() {
    let mut other = commit(&[]);
    other.leaf_count = 4;
    other.root = vec![0; 32];
    let report = run(
        &merkle_only(other),
        &Net::silent(),
        supplied(vec![(0, leaves_document(&leaves()))]),
    );
    assert_eq!(report.verdict, Verdict::Failed);
    assert_eq!(
        issue_lines(&report),
        ["SCHEMA_MERKLE_LEAF_COUNT_MISMATCH error merkle.0"]
    );
}

#[test]
fn supplied_bytes_that_are_no_leaves_list_are_a_malformed_list() {
    let mut trailing = leaves_document(&leaves());
    trailing.push(0x00);
    for bytes in [b"not a leaves list".to_vec(), trailing] {
        let report = run(
            &merkle_only(commit(&[])),
            &Net::silent(),
            supplied(vec![(0, bytes)]),
        );
        assert_eq!(report.verdict, Verdict::Failed);
        assert_eq!(
            issue_lines(&report),
            ["SCHEMA_MERKLE_LEAVES_MALFORMED error merkle.0"]
        );
    }
}

#[test]
fn a_malformed_list_from_a_gateway_speaks_against_the_gateway() {
    let net = routes(&[(at_gateway('a'), b"an error page")]);
    let report = run(&merkle_only(commit(&[ar('a')])), &net, |_| {});
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(merkle_checks(&report), [ContentCheck::NotChecked]);
    assert_eq!(
        issue_lines(&report),
        [
            "MERKLE_LEAVES_UNAVAILABLE error merkle.0",
            "URI_PROVIDER_INTEGRITY_MISMATCH warning merkle.0.uris.0",
        ]
    );
}

/// A checkpoint of a tiled log where a leaves list is expected.
fn checkpoint() -> Vec<u8> {
    // The base64 of the root is of no interest to a verifier that cannot
    // read the form at all.
    b"log.example/tree\n3\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n".to_vec()
}

#[test]
fn a_checkpoint_instead_of_a_leaves_list_fails_a_record_that_commits_to_nothing_else() {
    let report = run(
        &merkle_only(commit(&[])),
        &Net::silent(),
        supplied(vec![(0, checkpoint())]),
    );
    assert_eq!(report.verdict, Verdict::Failed);
    assert_eq!(merkle_checks(&report), [ContentCheck::NotChecked]);
    assert_eq!(issue_lines(&report), ["MERKLE_UNSUPPORTED error merkle.0"]);
}

#[test]
fn a_checkpoint_instead_of_a_leaves_list_is_only_noted_beside_an_item_claim() {
    let both = record_with_merkle(vec![item_of(CONTENT, &[])], vec![commit(&[])]);
    let report = run(&both, &Net::silent(), supplied(vec![(0, checkpoint())]));
    assert_eq!(report.verdict, Verdict::Valid);
    assert_eq!(issue_lines(&report), ["MERKLE_UNSUPPORTED info merkle.0"]);
}

#[test]
fn a_list_that_cannot_be_obtained_leaves_a_merkle_only_record_unverifiable() {
    let report = run(&merkle_only(commit(&[ar('a')])), &Net::silent(), |_| {});
    assert_eq!(report.verdict, Verdict::Unverifiable);
    assert_eq!(
        issue_lines(&report),
        [
            "MERKLE_LEAVES_UNAVAILABLE error merkle.0",
            "URI_FETCH_FAILED warning merkle.0.uris.0",
        ]
    );
}

#[test]
fn a_list_that_cannot_be_obtained_is_a_warning_beside_a_content_claim_that_was_verified() {
    let both = record_with_merkle(vec![item_of(CONTENT, &[ar('a')])], vec![commit(&[ar('b')])]);
    let net = routes(&[(at_gateway('a'), CONTENT)]);
    let report = run(&both, &net, |_| {});
    assert_eq!(report.verdict, Verdict::Valid);
    assert_eq!(checks(&report), [ContentCheck::Checked]);
    assert_eq!(merkle_checks(&report), [ContentCheck::NotChecked]);
    assert_eq!(
        issue_lines(&report),
        [
            "MERKLE_LEAVES_UNAVAILABLE warning merkle.0",
            "URI_FETCH_FAILED warning merkle.0.uris.0",
        ]
    );
}

#[test]
fn with_fetching_off_and_nothing_supplied_the_commitment_is_not_looked_at() {
    let document = leaves_document(&leaves());
    let net = routes(&[(at_gateway('a'), &document)]);
    let report = run(&merkle_only(commit(&[ar('a')])), &net, |input| {
        input.fetch_content = false;
    });
    assert_eq!(report.verdict, Verdict::Valid);
    assert_eq!(merkle_checks(&report), [ContentCheck::NotChecked]);
    assert!(report.issues.is_empty());
    assert!(net.urls().is_empty());
}

#[test]
fn a_list_supplied_for_a_commitment_the_record_does_not_have_is_reported_as_unused() {
    let document = leaves_document(&leaves());
    let report = run(
        &merkle_only(commit(&[])),
        &Net::silent(),
        supplied(vec![(0, document.clone()), (3, document)]),
    );
    assert_eq!(report.verdict, Verdict::Valid);
    assert_eq!(
        issue_lines(&report),
        ["OUT_OF_PROFILE_SKIPPED info merkle.3"]
    );
}

// ---------------------------------------------------------------------------
// What the run reports about its requests
// ---------------------------------------------------------------------------

#[test]
fn every_request_is_listed_with_its_purpose_in_the_order_made() {
    let record = item_with(&[ar('a'), ipfs_uri(CONTENT)]);
    let (tx_hash, tx) = tx_carrying(&body_of(&record), &[]);
    let mut served = koios_serving(KOIOS, &tx_hash, &tx, 50);
    served.push((at_gateway('a'), Reply::ok(CONTENT)));
    served.push((at_ipfs(CONTENT), Reply::ok(CONTENT)));
    let net = Net::of(served);
    let mut input = VerifyTxInput::new(&tx_hash);
    input.cardano_gateway_chain = Some(vec![KOIOS.to_string()]);
    input.arweave_gateway_chain = Some(vec![GATEWAY.to_string()]);
    input.ipfs_gateway_chain = Some(vec![IPFS.to_string()]);
    input.fetch_outbound = Some(&net);
    let report = verify_tx(&input).expect("a report");
    assert_eq!(report.verdict, Verdict::Valid);
    let rows: Vec<String> = report
        .audit_trail
        .iter()
        .map(|call| {
            format!(
                "{} {} {}",
                call.purpose.as_str(),
                call.method.as_str(),
                call.status.map_or("null".to_string(), |s| s.to_string())
            )
        })
        .collect();
    // The content is at its first address: the second address is asked too,
    // because an IPFS address can be checked against the bytes it names.
    assert_eq!(
        rows,
        [
            "cardano POST 200",
            "cardano POST 200",
            "cardano GET 200",
            "arweave GET 200",
            "ipfs GET 200",
        ]
    );
}
