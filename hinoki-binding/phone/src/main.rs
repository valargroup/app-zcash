//! The wallet's side of a key switch with the Ledger apps: Vizor's key switch demo, with its phone
//! and its chain, which takes the two apps for a Keystone.
//!
//!   hinoki-phone [--seed <hex>] <folder> <command to carry a request to the apps>...
//!
//! The demo's phone shows a request as QR codes. This reads the payload back out of them, has the
//! command (host/serve.py) carry what the apps need of it to them, and shows the phone their answer
//! as a Keystone would. It pairs, tries key switches that the Zcash app must refuse, and then makes
//! the real one. The SigHash that the Zcash app works out has to be the demo's, and the demo's chain
//! has to accept the transaction. With the device's BIP 39 seed it also checks that the Zcash app has
//! the keys that the demo's virtual Keystone derives from it.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{exit, Command},
    time::Instant,
};

use hw_demo::{phone::Phone, Demo, Signer};
use key_switch::{
    device::Device,
    tx::Transaction,
    wire::{note_bytes, Draft, OrchardNotes, Request, Response},
};
use orchard::Address;
use serde_json::Value;
use ur_registry::{traits::RegistryItem, zcash::zcash_pczt::ZcashPczt};

/// host/serve.py's exit status when a request fails the Zcash app's checks.
const REFUSED: i32 = 3;
/// The Zcash app's request to prepare a key switch.
const PREPARE: &[u8] = &[0];

/// The way to the app.
struct Link {
    folder: PathBuf,
    command: Vec<String>,
}

impl Link {
    /// Has the app answer `request`, for a key switch with this SigHash if one is given. Returns its
    /// answer, or `None` if the request failed its checks.
    fn ask(&self, name: &str, request: &[u8], sighash: Option<[u8; 32]>) -> Option<Vec<u8>> {
        let path = |kind: &str| self.folder.join(format!("{name}-{kind}.bin"));
        fs::write(path("request"), request).expect("the request's file");
        println!("== {name}: a request of {} bytes", request.len());
        let start = Instant::now();
        let status = Command::new(&self.command[0])
            .args(&self.command[1..])
            .arg("--request")
            .arg(path("request"))
            .arg("--response")
            .arg(path("response"))
            .args(sighash.map(|sighash| format!("--sighash={}", hex::encode(sighash))))
            .status()
            .expect("the command runs");
        println!("== {name}: {status} after {:.0} s", start.elapsed().as_secs_f32());
        match status.code() {
            Some(0) => Some(fs::read(path("response")).expect("the response's file")),
            Some(REFUSED) => None,
            _ => exit(1),
        }
    }

    /// Checks that the app refuses `request`.
    fn refuses(&self, name: &str, request: &Notes) {
        assert!(self.ask(name, &request.encode(), None).is_none(), "{name} was not refused");
    }
}

/// The request in the QR codes the phone shows.
fn shown(demo: &Demo) -> Vec<u8> {
    let mut decoder = ur::Decoder::default();
    for frame in demo.snapshot()["keystone"]["frames"].as_array().expect("the phone's frames") {
        let frame = frame.as_str().expect("a frame").to_lowercase();
        decoder.receive(&frame).expect("a valid frame");
    }
    let message = decoder.message().expect("a message").expect("every frame");
    ZcashPczt::try_from(message).expect("a payload").get_data()
}

/// Shows the phone `response` as QR codes and prints what it logs. Stops on an error.
fn scan(demo: &mut Demo, response: Vec<u8>) {
    let cbor: Vec<u8> = ZcashPczt::new(response).try_into().expect("a payload");
    let kind = ZcashPczt::get_registry_type().get_type();
    let mut encoder = ur::Encoder::new(&cbor, 200, kind).expect("an encoder");
    let frames: Vec<String> =
        (0..encoder.fragment_count()).map(|_| encoder.next_part().expect("a frame")).collect();
    run(demo, &format!("qr:{}", frames.join("\n")));
    run(demo, "phone_continue");
}

/// Has the phone do something and prints what it logs. Stops on an error.
fn run(demo: &mut Demo, action: &str) {
    let log = |demo: &Demo| demo.snapshot()["log"].as_array().expect("a log").clone();
    let before = log(demo).len();
    demo.run(action);
    for entry in &log(demo)[before..] {
        let text = |field: &str| entry[field].as_str().expect("text").to_owned();
        println!("   {}: {} ({})", text("actor"), text("text"), text("outcome"));
        assert!(matches!(&*text("outcome"), "ok" | "info"), "the demo stopped");
    }
}

/// A key switch to approve, as the Zcash app takes it: the notes it is made from.
#[derive(Clone)]
struct Notes {
    expiry_height: u32,
    /// Each JoinSplit, with the hash of each output's payload.
    joinsplits: Vec<(Draft, Vec<[u8; 32]>)>,
    orchard: Vec<OrchardNotes>,
    /// The SigHash that the demo has for it.
    sighash: [u8; 32],
}

impl Notes {
    /// Those of the phone's `request`.
    fn new(request: &[u8]) -> Self {
        let Request::KeySwitch { transaction, joinsplits, orchard } =
            Request::decode(request).expect("the phone's request")
        else {
            panic!("not a key switch");
        };
        let transaction = Transaction::decode_unsigned(&transaction, true).expect("its transaction");
        let hashes = transaction
            .joinsplits
            .iter()
            .map(|joinsplit| joinsplit.outputs.iter().map(|output| output.payload.hash().0).collect());
        Self {
            expiry_height: transaction.expiry_height,
            joinsplits: joinsplits.into_iter().zip(hashes).collect(),
            orchard,
            sighash: transaction.sighash(),
        }
    }

    /// The same with its notes changed by `change`.
    fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut changed = self.clone();
        change(&mut changed);
        changed
    }

    /// The request's bytes, as docs/APDU.md lays them out.
    fn encode(&self) -> Vec<u8> {
        let mut request = vec![3];
        request.extend(self.expiry_height.to_le_bytes());
        request.push(self.joinsplits.len() as u8);
        for (Draft { inputs, outputs }, payload_hashes) in &self.joinsplits {
            request.extend([inputs.len() as u8, outputs.len() as u8]);
            request.extend(inputs.iter().flat_map(note_bytes));
            for ((address, value, rseed, ..), payload_hash) in outputs.iter().zip(payload_hashes) {
                request.extend(address.to_raw_address_bytes());
                request.extend(value.to_le_bytes());
                request.extend(rseed);
                request.extend(payload_hash);
                // No other receivers of the address.
                request.push(0);
            }
        }
        request.push(self.orchard.len() as u8);
        request.extend(self.orchard.iter().flatten().flat_map(note_bytes));
        request
    }
}

/// Another device, and its new address.
fn stranger() -> Address {
    let device = Device::from_seed(&[7; 32]).expect("another device");
    let mut other = Phone::default();
    other.accept_export(&device.profile().encode()).expect("its keys");
    other.new_address(0).expect("its address")
}

fn main() {
    let mut args: Vec<String> = env::args().skip(1).collect();
    let seed = (args.first().map(String::as_str) == Some("--seed"))
        .then(|| hex::decode(args.drain(..2).nth(1).expect("a seed")).expect("a seed in hex"));
    if args.len() < 2 {
        eprintln!("usage: hinoki-phone [--seed <hex>] <folder> <command>...");
        exit(2);
    }
    let link = Link { folder: Path::new(&args[0]).to_owned(), command: args.split_off(1) };
    fs::create_dir_all(&link.folder).expect("the folder");

    let mut demo = Demo::open(None, Signer::Qr).expect("the demo");
    let answer = link.ask("pairing", PREPARE, None).expect("the device paired");
    let (fvk, rest) = answer.split_first_chunk().expect("the viewing key");
    let (secret, public_key) = rest.split_first_chunk().expect("the trapdoor secret");
    let public_key = public_key.try_into().expect("the Bonsai public key");
    let response = Response::Export { fvk: *fvk, secret: *secret, public_key }.encode();
    if let Some(seed) = seed {
        let keystone = Device::from_seed(&seed).expect("the virtual Keystone");
        assert_eq!(response, keystone.profile().encode(), "the app's keys are not a Keystone's");
        println!("   the app has the keys a Keystone has for its seed");
    }
    scan(&mut demo, response.clone());
    let mut phone = Phone::default();
    phone.accept_export(&response).expect("the device's keys");

    run(&mut demo, "key_switch");
    let request = Notes::new(&shown(&demo));
    assert!(!request.orchard.is_empty(), "the demo's wallet has old Orchard notes");
    let refuses = |name: &str, change: &dyn Fn(&mut Notes)| link.refuses(name, &request.with(change));
    refuses("a-note-twice", &|notes| notes.joinsplits[1] = notes.joinsplits[0].clone());
    refuses("an-orchard-note-twice", &|notes| notes.orchard[0][1] = notes.orchard[0][0]);
    refuses("too-many-proofs", &|notes| notes.orchard.push(notes.orchard[0]));
    refuses("a-large-fee", &|notes| notes.joinsplits[0].0.outputs[0].1 -= 500_000);
    // The user came to move the notes to their Bonsai key, not to pay or to keep them where they are.
    refuses("a-payment", &|notes| {
        let outputs = &mut notes.joinsplits[0].0.outputs;
        outputs[0].1 -= 1;
        (outputs[1].0, outputs[1].1) = (stranger(), 1);
    });
    let old_address = phone.old_address().expect("the old address");
    refuses("an-old-address", &|notes| notes.joinsplits[0].0.outputs[0].0 = old_address);

    let auth_proof = link
        .ask("key-switch", &request.encode(), Some(request.sighash))
        .expect("the device proved the key switch");
    scan(&mut demo, Response::KeySwitch { auth_proof }.encode());
    let switched = demo.snapshot()["wallet"]["switched"] == Value::Bool(true);
    println!("the demo chain accepted the key switch: {switched}");
    exit(i32::from(!switched));
}
