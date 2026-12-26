//! The packages that verify a Sigstore bundle, where the other tests have a verifier of
//! their own: what they take and what they refuse. They read the system's clock, so the
//! lists here are signed a moment ago. No root is updated here, since that would go over
//! the network.

use super::custody::{
    chosen, every_shared_key_check, releaser, signed_release, signed_well, signed_wrongly,
    KEY_CHECKS,
};
use super::holder::{bytes_of, Holder};
use super::hosts::AUTHORITY;
use super::support::{number, refused, text, vectors};
use crate::batches::custody::{verify_pair, Pair, Root, Sigstore as _, ISSUER, SIGNER};
use crate::batches::sigstore::{Packages, RootVerifier};
use crate::batches::trust::clock;
use sigstore_trust_root::TrustedRoot;
use std::sync::Arc;

const UNVERIFIED: &str = "custody_signature_invalid";

/// A verifier that goes by the root with this JSON.
fn of_root(json: &str) -> RootVerifier {
    RootVerifier::of(&TrustedRoot::from_json(json).unwrap()).unwrap()
}

/// The root of the authority that signs these tests' lists.
fn own_root() -> Root {
    let own = of_root(&AUTHORITY.trusted_root().to_string());
    Root::updated(Arc::new(own), None)
}

fn list() -> Vec<u8> {
    bytes_of(&Holder::list())
}

#[test]
fn a_list_that_is_signed_as_it_should_be_verifies_at_its_log_time() {
    let (root, at) = (own_root(), clock() - 5);
    for pair in signed_well(&list(), at) {
        assert_eq!(verify_pair(&root, &pair).unwrap(), at);
    }
}

#[test]
fn a_list_with_one_thing_wrong_about_its_signature_is_refused() {
    let root = own_root();
    for (name, pair) in signed_wrongly(&list(), clock() - 5) {
        refused(name, 4, UNVERIFIED, verify_pair(&root, &pair));
    }
}

#[test]
fn a_log_time_that_the_systems_clock_has_not_reached_is_refused() {
    let root = own_root();
    for pair in signed_well(&list(), clock() + 600) {
        refused("a log time ahead", 4, UNVERIFIED, verify_pair(&root, &pair));
    }
}

/// Under the root that comes with the package, which is Sigstore's public one.
#[test]
fn a_document_that_the_gateways_repository_signed_verifies_for_its_own_signer() {
    let public = RootVerifier::packaged().unwrap();
    let own = of_root(&AUTHORITY.trusted_root().to_string());
    let Pair { list, bundle } = signed_release();
    let bundle = String::from_utf8(bundle).unwrap();
    let signer = releaser();
    let signed = public.verify_for(&list, &bundle, &signer, ISSUER).unwrap();
    assert_eq!(
        (signed.identity, signed.issuer),
        (signer.clone(), ISSUER.to_owned())
    );
    assert_eq!(signed.log_time, 1_795_818_814);
    let more = [&list[..], b"\n"].concat();
    for (name, verifier, list, signer, issuer) in [
        ("another signer", &public, &list, SIGNER, ISSUER),
        (
            "a signer's start",
            &public,
            &list,
            &signer[..signer.len() - 1],
            ISSUER,
        ),
        (
            "another issuer",
            &public,
            &list,
            &signer[..],
            "https://unit.test",
        ),
        ("other bytes", &public, &more, &signer[..], ISSUER),
        ("another root", &own, &list, &signer[..], ISSUER),
    ] {
        let signed = verifier.verify_for(list, &bundle, signer, issuer);
        assert!(signed.is_none(), "{name}");
    }
}

/// It is no custody list: another workflow signed it.
#[test]
fn a_document_of_another_workflow_is_refused_as_a_custody_list() {
    let packaged = Root::packaged(Packages.packaged_root().unwrap());
    let got = chosen(&packaged, [Some(&signed_release()), None]);
    let message = refused("another workflow", 4, UNVERIFIED, got);
    let end = "The Sigstore root could not be updated: the packaged Sigstore root may be outdated";
    assert!(message.ends_with(end), "{message}");
}

/// The shared evidence is of 28 January 2027. Until then the package refuses all of its
/// log times, and from then on every case has its one outcome here too.
#[test]
fn the_shared_key_checks_have_their_outcomes_once_their_time_has_come() {
    let file = vectors(KEY_CHECKS);
    let shared = of_root(text(&file["trusted_root_json"]));
    let root = Root::updated(Arc::new(shared), None);
    let part = |name: &str| text(&file["valid"][name]).as_bytes().to_vec();
    let pair = Pair {
        list: part("custody_list_json"),
        bundle: part("custody_bundle_json"),
    };
    // The last log time in it is five minutes after its own time.
    if clock() < number(&file["now"]) + 600 {
        // CI says so where it moves the clock, and then the cases have to run.
        let moved = std::env::var_os("TRUSTEDROUTER_TEST_LATER_DAY");
        assert_eq!(moved, None, "the clock is where it was");
        refused(
            "ahead of its time",
            4,
            UNVERIFIED,
            verify_pair(&root, &pair),
        );
    } else {
        every_shared_key_check(&root);
    }
}
