#![no_main]

use std::sync::OnceLock;

use anyhow::Result;
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use mpc::circuit::Circuit;
use mpc::direct;
use mpc::engine::{Params, Transport};

#[derive(Arbitrary, Debug)]
struct TransportInput {
    party: u8,
    seed: [u8; 32],
    context: Vec<u8>,
    rounds: Vec<Vec<Vec<u8>>>,
}

struct FuzzTransport {
    rounds: Vec<Vec<Vec<u8>>>,
    cursor: usize,
}

impl Transport for FuzzTransport {
    async fn exchange(&mut self, _round: u64, outgoing: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>> {
        let Some(row) = self.rounds.get(self.cursor) else {
            anyhow::bail!("fuzz input exhausted");
        };
        self.cursor += 1;

        let parties = outgoing.len();
        let mut incoming = Vec::with_capacity(parties);
        for i in 0..parties {
            let mut msg = row.get(i).cloned().unwrap_or_default();
            msg.truncate(4096);
            incoming.push(msg);
        }
        Ok(incoming)
    }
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

fuzz_target!(|input: TransportInput| {
    let params = Params::new(3, 1).expect("valid");
    let party = usize::from(input.party) % 3;
    let circuit = cached_circuit();
    let context = &input.context[..input.context.len().min(64)];

    let mut transport = FuzzTransport {
        rounds: input.rounds.into_iter().take(16).collect(),
        cursor: 0,
    };

    runtime().block_on(async {
        let _ = direct::generate(
            &mut transport,
            params,
            party,
            1,
            circuit,
            &input.seed,
            context,
        )
        .await;
    });
});
