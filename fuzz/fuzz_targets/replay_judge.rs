#![no_main]

use std::collections::BTreeSet;
use std::sync::OnceLock;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use mpc::circuit::Circuit;
use mpc::direct;
use mpc::engine::Params;
use mpc::replay::{Evidence, judge, replay};

#[derive(Arbitrary, Debug)]
struct FuzzEvidence {
    seed: [u8; 32],
    received: Vec<Vec<Option<Vec<u8>>>>,
    relay_missing: Vec<(u8, u8, u8)>,
}

#[derive(Arbitrary, Debug)]
struct JudgeInput {
    party_to_replay: u8,
    context: Vec<u8>,
    evidences: Vec<Option<FuzzEvidence>>,
    submitted: Vec<bool>,
}

fn cached_circuit() -> &'static Circuit {
    static CIRCUIT: OnceLock<Circuit> = OnceLock::new();
    CIRCUIT.get_or_init(|| {
        let params = Params::new(3, 1).expect("valid params");
        direct::circuit(params, 1).expect("valid circuit")
    })
}

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("rt")
    })
}

fn to_evidence(raw: FuzzEvidence) -> Evidence {
    let received = raw
        .received
        .into_iter()
        .take(8)
        .map(|row| {
            row.into_iter()
                .take(5)
                .map(|cell| cell.map(|mut bytes| {
                    bytes.truncate(1024);
                    bytes
                }))
                .collect()
        })
        .collect();

    let relay_missing: BTreeSet<(usize, usize, u64)> = raw
        .relay_missing
        .into_iter()
        .take(16)
        .map(|(s, r, rd)| (usize::from(s), usize::from(r), u64::from(rd)))
        .collect();

    Evidence {
        seed: raw.seed,
        received,
        relay_missing,
    }
}

fuzz_target!(|input: JudgeInput| {
    let params = Params::new(3, 1).expect("valid");
    let circuit = cached_circuit();
    let context = &input.context[..input.context.len().min(64)];

    let mut evidences: Vec<Option<Evidence>> = input
        .evidences
        .into_iter()
        .take(5)
        .map(|opt| opt.map(to_evidence))
        .collect();

    let mut submitted = input.submitted;
    submitted.truncate(5);

    runtime().block_on(async {
        if let Some(Some(ev)) = evidences.first() {
            let party = usize::from(input.party_to_replay) % 3;
            let _ = replay(params, party, 1, circuit, context, ev).await;
        }

        // Exercise both exact-length and mismatched-length calls to `judge`.
        let _ = judge(params, 1, circuit, context, &evidences, &submitted).await;

        evidences.resize_with(3, || None);
        submitted.resize(3, false);
        let _ = judge(params, 1, circuit, context, &evidences, &submitted).await;
    });
});
