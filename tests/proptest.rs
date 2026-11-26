//! Property-based tests for `fedimint-mpc`:
//! - `GF(2^8)` and `GF((2^8)^16)` field axioms and Lagrange interpolation
//! - Berlekamp-Welch + subset fallback share reconstruction under arbitrary
//!   committee sizes, thresholds, corruptions, and malformed inputs
//! - Pure-Rust low-depth SHA-256 circuit equivalence against `sha2::Sha256`
//! - Bit/byte conversion round-trips
//! - Active-security abort + deterministic blame attribution under random
//!   tampering (no false accusations of honest parties)

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use anyhow::Result;
use mpc::MAX_PARTIES;
use mpc::circuit::{bits, bytes, direct as direct_circuit};
use mpc::direct::{self, Share, reconstruct, reconstruct_with_subset};
use mpc::engine::{Params, Transport};
use mpc::field::{F, Gf128, evaluate, evaluate_ext, inverse, point, weights};
use mpc::replay::{Evidence, Received, judge};
use proptest::prelude::*;
use sha2::{Digest as _, Sha256};
use tokio::sync::mpsc;

fn arb_gf128() -> impl Strategy<Value = Gf128> {
    any::<[u8; 16]>().prop_map(Gf128::from_bytes)
}

fn arb_distinct_points(min_len: usize, max_len: usize) -> impl Strategy<Value = Vec<usize>> {
    prop::collection::btree_set(0usize..=255, min_len..=max_len)
        .prop_map(|set| set.into_iter().collect())
}

fn make_shamir_shares(
    preimage: [u8; 32],
    parties: usize,
    threshold: usize,
    poly_seed: [u8; 32],
) -> Vec<Share> {
    let mut state = poly_seed;
    let mut polys = Vec::with_capacity(32);

    for byte in preimage {
        let mut coeffs = Vec::with_capacity(threshold);
        coeffs.push(F(byte));
        for _ in 1..threshold {
            state = Sha256::digest(state).into();
            coeffs.push(F(state[0]));
        }
        polys.push(coeffs);
    }

    (0..parties)
        .map(|party| {
            let x = point(party + 1);
            let value = std::array::from_fn(|b| evaluate(&polys[b], x).0);
            Share::new(party, value)
        })
        .collect()
}

proptest! {
    #[test]
    fn gf256_and_gf128_axioms(
        u_raw in any::<u8>(),
        v_raw in any::<u8>(),
        w_raw in any::<u8>(),
        a in arb_gf128(),
        b in arb_gf128(),
        c in arb_gf128(),
    ) {
        let u = F(u_raw);
        let v = F(v_raw);
        let w = F(w_raw);

        // GF(2^8) field axioms
        prop_assert_eq!(u + v, v + u);
        prop_assert_eq!(u + u, F(0));
        prop_assert_eq!(u * v, v * u);
        prop_assert_eq!((u * v) * w, u * (v * w));
        prop_assert_eq!(u * (v + w), u * v + u * w);
        prop_assert_eq!(u * F(1), u);
        if u != F(0) {
            prop_assert_eq!(u * inverse(u), F(1));
        }

        // GF((2^8)^16) axioms + embedding homomorphism
        prop_assert_eq!(a + b, b + a);
        prop_assert_eq!(a + a, Gf128::ZERO);
        prop_assert_eq!(a * b, b * a);
        prop_assert_eq!((a * b) * c, a * (b * c));
        prop_assert_eq!(a * (b + c), a * b + a * c);
        prop_assert_eq!(a * Gf128::embed(F(1)), a);
        prop_assert_eq!(Gf128::from_bytes(a.to_bytes()), a);
        prop_assert_eq!(Gf128::embed(u) + Gf128::embed(v), Gf128::embed(u + v));
        prop_assert_eq!(Gf128::embed(u) * Gf128::embed(v), Gf128::embed(u * v));
        prop_assert_eq!(a * Gf128::embed(u), a.scale(u));
    }

    #[test]
    fn lagrange_interpolation_base_and_extension(
        pts in arb_distinct_points(2, 16),
        target_base in 0usize..=255,
        target_ext in arb_gf128(),
        seed in any::<[u8; 32]>(),
    ) {
        let deg = pts.len();
        let mut st = seed;
        let base_coeffs: Vec<F> = (0..deg)
            .map(|_| {
                st = Sha256::digest(st).into();
                F(st[0])
            })
            .collect();

        let base_evals: Vec<F> = pts.iter().map(|&p| evaluate(&base_coeffs, point(p))).collect();
        let w = weights(&pts, target_base);
        let interp_base = base_evals
            .iter()
            .zip(&w)
            .fold(F(0), |acc, (&e, &wi)| acc + e * wi);
        prop_assert_eq!(interp_base, evaluate(&base_coeffs, point(target_base)));

        let ext_coeffs: Vec<Gf128> = (0..deg)
            .map(|_| {
                st = Sha256::digest(st).into();
                Gf128::from_bytes(st[..16].try_into().expect("16 bytes"))
            })
            .collect();
        let ext_evals: Vec<Gf128> = pts
            .iter()
            .map(|&p| evaluate_ext(&ext_coeffs, point(p)))
            .collect();

        let interp_ext_at_base = ext_evals
            .iter()
            .zip(&w)
            .fold(Gf128::ZERO, |acc, (&e, &wi)| acc + e.scale(wi));
        prop_assert_eq!(interp_ext_at_base, evaluate_ext(&ext_coeffs, point(target_base)));

        let basis = Gf128::lagrange_basis(&pts, target_ext);
        let interp_ext = ext_evals
            .iter()
            .zip(&basis)
            .fold(Gf128::ZERO, |acc, (&e, &bi)| acc + e * bi);
        let direct_ext = ext_coeffs
            .iter()
            .rev()
            .fold(Gf128::ZERO, |acc, &c| acc * target_ext + c);
        prop_assert_eq!(interp_ext, direct_ext);
    }

    #[test]
    fn bits_bytes_roundtrip(data in prop::collection::vec(any::<u8>(), 0..=128)) {
        prop_assert_eq!(bytes(&bits(&data)), data);
    }

    #[test]
    fn sha256_circuit_matches_sha2_for_random_messages(
        parties in 3usize..=8,
        msg in any::<[u8; 32]>(),
        mask_seed in any::<[u8; 32]>(),
    ) {
        let circuit = direct_circuit(parties, 1).expect("valid circuit");
        let expected: [u8; 32] = Sha256::digest(msg).into();

        // Split `msg` across `parties` via XOR.
        let mut st = mask_seed;
        let mut shares = Vec::with_capacity(parties);
        let mut xor_acc = [0u8; 32];
        for _ in 1..parties {
            st = Sha256::digest(st).into();
            for (a, &b) in xor_acc.iter_mut().zip(&st) {
                *a ^= b;
            }
            shares.push(st);
        }
        let first: [u8; 32] = std::array::from_fn(|i| msg[i] ^ xor_acc[i]);
        shares.insert(0, first);

        let inputs: Vec<Vec<bool>> = shares.iter().map(|s| bits(s)).collect();
        let out = circuit.evaluate(&inputs);
        let got = bytes(&out);
        prop_assert_eq!(got.as_slice(), expected.as_slice());
    }

    #[test]
    fn reconstruct_recovers_with_corrupted_shares_and_rejects_exact_culprits(
        parties in 3usize..=15,
        preimage in any::<[u8; 32]>(),
        poly_seed in any::<[u8; 32]>(),
        corrupt_seed in any::<[u8; 32]>(),
        corrupt_ratio in 0usize..=100,
    ) {
        let max_degree = (parties - 1) / 2;
        let degree = 1 + (usize::from(corrupt_seed[0]) % max_degree);
        let threshold = degree + 1;
        let max_recoverable = (parties - threshold).min(degree);
        // Keep combinations well within `MAX_SUBSET_TRIALS` even when beyond BW radius.
        let corrupt_count = if max_recoverable == 0 {
            0
        } else {
            corrupt_ratio % (max_recoverable + 1)
        };

        let payment_hash: [u8; 32] = Sha256::digest(preimage).into();
        let mut shares = make_shamir_shares(preimage, parties, threshold, poly_seed);

        // Pick `corrupt_count` distinct parties to corrupt deterministically.
        let mut corrupted = BTreeSet::new();
        let mut st = corrupt_seed;
        while corrupted.len() < corrupt_count {
            st = Sha256::digest(st).into();
            corrupted.insert(usize::from(st[0]) % parties);
        }

        for &idx in &corrupted {
            let mut val = *shares[idx].value();
            let byte_pos = usize::from(corrupt_seed[idx % 32]) % 32;
            let flip = (corrupt_seed[(idx + 1) % 32]) | 1;
            val[byte_pos] ^= flip;
            shares[idx] = Share::new(idx, val);
        }

        let recovered = reconstruct(&payment_hash, threshold, &shares)
            .expect("recoverable corruption must reconstruct");
        prop_assert_eq!(recovered.preimage, preimage);
        let got_rejected: BTreeSet<usize> = recovered.rejected.iter().copied().collect();
        prop_assert_eq!(got_rejected, corrupted.clone());

        // `reconstruct_with_subset` using an honest subset must agree identically.
        let honest_subset: Vec<usize> = (0..parties)
            .filter(|p| !corrupted.contains(p))
            .take(threshold)
            .collect();
        let via_subset =
            reconstruct_with_subset(&payment_hash, threshold, &shares, &honest_subset)
                .expect("honest subset must reconstruct");
        prop_assert_eq!(via_subset.preimage, preimage);
        let subset_rejected: BTreeSet<usize> = via_subset.rejected.iter().copied().collect();
        prop_assert_eq!(subset_rejected, corrupted);
    }

    #[test]
    fn reconstruct_rejects_unrecoverable_and_malformed_inputs(
        parties in 3usize..=10,
        preimage in any::<[u8; 32]>(),
        poly_seed in any::<[u8; 32]>(),
        wrong_hash in any::<[u8; 32]>(),
    ) {
        let threshold = (parties - 1) / 2 + 1;
        let payment_hash: [u8; 32] = Sha256::digest(preimage).into();
        let shares = make_shamir_shares(preimage, parties, threshold, poly_seed);

        // Fewer than `threshold` shares must fail.
        prop_assert!(reconstruct(&payment_hash, threshold, &shares[..threshold - 1]).is_err());

        // Duplicate party index must fail.
        let mut dup = vec![Share::new(0, *shares[0].value())];
        for s in &shares[..threshold] {
            dup.push(Share::new(s.party(), *s.value()));
        }
        prop_assert!(reconstruct(&payment_hash, threshold, &dup).is_err());

        // Out-of-range party index must fail.
        let mut oor: Vec<Share> = shares
            .iter()
            .map(|s| Share::new(s.party(), *s.value()))
            .collect();
        oor[0] = Share::new(MAX_PARTIES, *shares[0].value());
        prop_assert!(reconstruct(&payment_hash, threshold, &oor).is_err());

        // Wrong payment hash must never succeed.
        if wrong_hash != payment_hash {
            prop_assert!(reconstruct(&wrong_hash, threshold, &shares).is_err());
        }

        // Corrupting `parties - threshold + 1` shares independently across all
        // 32 bytes leaves fewer than `threshold` honest shares, so
        // reconstruction must fail (and never return a wrong preimage).
        let mut too_corrupt: Vec<Share> = shares
            .iter()
            .map(|s| Share::new(s.party(), *s.value()))
            .collect();
        for (idx, share) in too_corrupt
            .iter_mut()
            .take(parties - threshold + 1)
            .enumerate()
        {
            let mut v = *share.value();
            for (b, byte) in v.iter_mut().enumerate() {
                *byte ^= ((idx as u8).wrapping_mul(37).wrapping_add(b as u8)) | 1;
            }
            *share = Share::new(share.party(), v);
        }
        prop_assert!(reconstruct(&payment_hash, threshold, &too_corrupt).is_err());
    }
}

type Message = (u64, Vec<u8>);

struct RecordingTamper {
    party: usize,
    tamper: Option<(u64, usize, usize, u8)>,
    senders: Vec<Option<mpsc::UnboundedSender<Message>>>,
    receivers: Vec<Option<mpsc::UnboundedReceiver<Message>>>,
    received: Arc<Mutex<Received>>,
}

impl Transport for RecordingTamper {
    async fn exchange(&mut self, round: u64, mut outgoing: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>> {
        if let Some((target_round, recipient, offset, mask)) = self.tamper
            && target_round == round
            && !outgoing[recipient].is_empty()
        {
            let idx = offset % outgoing[recipient].len();
            outgoing[recipient][idx] ^= mask;
        }

        for (sender, message) in self.senders.iter().zip(outgoing) {
            if let Some(sender) = sender {
                let _ = sender.send((round, message));
            }
        }

        let parties = self.senders.len();
        self.received
            .lock()
            .expect("not poisoned")
            .push(vec![None; parties]);

        let mut incoming = vec![Vec::new(); parties];
        for (from, receiver) in self.receivers.iter_mut().enumerate() {
            let Some(receiver) = receiver else {
                continue;
            };
            let Some((recv_round, msg)) = receiver.recv().await else {
                anyhow::bail!("peer closed");
            };
            anyhow::ensure!(recv_round == round, "round mismatch");
            self.received.lock().expect("not poisoned")[usize::try_from(round)?][from] =
                Some(msg.clone());
            incoming[from] = msg;
        }
        Ok(incoming)
    }
}

fn recording_mesh(
    parties: usize,
    cheater: usize,
    tamper: (u64, usize, usize, u8),
) -> Vec<RecordingTamper> {
    let mut transports: Vec<_> = (0..parties)
        .map(|party| RecordingTamper {
            party,
            tamper: if party == cheater { Some(tamper) } else { None },
            senders: (0..parties).map(|_| None).collect(),
            receivers: (0..parties).map(|_| None).collect(),
            received: Arc::new(Mutex::new(vec![])),
        })
        .collect();

    for from in 0..parties {
        for to in 0..parties {
            if from != to {
                let (tx, rx) = mpsc::unbounded_channel();
                transports[from].senders[to] = Some(tx);
                transports[to].receivers[from] = Some(rx);
            }
        }
    }
    transports
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(6))]

    #[test]
    fn random_tampering_aborts_and_never_falsely_convicts_honest_party(
        use_five in any::<bool>(),
        cheater_raw in 0usize..5,
        victim_offset in 1usize..5,
        round in prop_oneof![0u64..15, 200u64..220, 450u64..470],
        byte_offset in 0usize..64,
        bit_pos in 0u8..8,
        salt in any::<u8>(),
    ) {
        let (parties, degree) = if use_five { (5, 2) } else { (3, 1) };
        let cheater = cheater_raw % parties;
        let victim = (cheater + (victim_offset % (parties - 1)) + 1) % parties;
        let mask = 1u8 << bit_pos;

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");

        rt.block_on(async {
            let params = Params::new(parties, degree).expect("valid");
            let circuit = Arc::new(direct::circuit(params, 1).expect("valid"));
            let seeds: Vec<[u8; 32]> = (0..parties)
                .map(|p| {
                    let mut s = [salt; 32];
                    s[0] = u8::try_from(p).expect("small");
                    s
                })
                .collect();

            let tasks: Vec<_> = recording_mesh(parties, cheater, (round, victim, byte_offset, mask))
                .into_iter()
                .map(|mut transport| {
                    let circuit = circuit.clone();
                    let seed = seeds[transport.party];
                    tokio::spawn(async move {
                        let party = transport.party;
                        let res = direct::generate(
                            &mut transport,
                            params,
                            party,
                            1,
                            &circuit,
                            &seed,
                            b"proptest-tamper",
                        )
                        .await;
                        let rec = transport.received.lock().expect("not poisoned").clone();
                        (res.is_ok(), rec)
                    })
                })
                .collect();

            let mut evidence = Vec::with_capacity(parties);
            let mut completed = Vec::with_capacity(parties);
            for (party, task) in tasks.into_iter().enumerate() {
                let (ok, rec) = task.await.expect("task");
                completed.push(ok);
                evidence.push(Some(Evidence::new(seeds[party], rec)));
            }

            // If tampering landed within the run's rounds and modified a message,
            // judge must never falsely convict any honest party, and whenever any
            // party failed the cheater must be convicted.
            let verdict = judge(
                params,
                1,
                &circuit,
                b"proptest-tamper",
                &evidence,
                &completed,
            )
            .await
            .expect("judge succeeds");

            for honest in (0..parties).filter(|&p| p != cheater) {
                assert!(
                    !verdict.culprits.contains(&honest),
                    "honest party {honest} was falsely convicted (cheater={cheater}, round={round})"
                );
            }
            if completed.iter().any(|&ok| !ok) {
                assert!(
                    verdict.culprits.contains(&cheater),
                    "cheater {cheater} was not convicted on failed run (round={round})"
                );
            }
        });
    }
}
