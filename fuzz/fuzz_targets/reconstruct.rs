#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use mpc::direct::{Share, reconstruct, reconstruct_with_subset};
use sha2::{Digest as _, Sha256};

#[derive(Arbitrary, Debug)]
struct ReconstructInput {
    payment_hash: [u8; 32],
    threshold: u8,
    shares: Vec<(u8, [u8; 32])>,
    subset_parties: Vec<u8>,
}

fuzz_target!(|input: ReconstructInput| {
    let threshold = usize::from(input.threshold);
    let shares: Vec<Share> = input
        .shares
        .into_iter()
        .take(40)
        .map(|(party, value)| Share::new(usize::from(party), value))
        .collect();

    if let Ok(recovered) = reconstruct(&input.payment_hash, threshold, &shares) {
        let digest: [u8; 32] = Sha256::digest(recovered.preimage).into();
        assert_eq!(digest, input.payment_hash);
    }

    let subset: Vec<usize> = input
        .subset_parties
        .into_iter()
        .take(40)
        .map(usize::from)
        .collect();

    if let Ok(recovered) =
        reconstruct_with_subset(&input.payment_hash, threshold, &shares, &subset)
    {
        let digest: [u8; 32] = Sha256::digest(recovered.preimage).into();
        assert_eq!(digest, input.payment_hash);
    }
});
