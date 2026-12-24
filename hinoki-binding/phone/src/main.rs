//! The wallet's side of a key switch with the Ledger apps: Vizor's key switch demo, with its phone
//! and its chain, which takes the two apps for a Keystone.
//!
//!   hinoki-phone [--seed <hex>] <folder> <command to carry a request to the apps>...
//!
//! The demo's phone shows a request as QR codes. This reads the payload back out of them, has the
//! command (host/serve.py) carry it to the apps, and shows the phone their response the same way.
//! It pairs, tries key switches that the Zcash app must refuse, and then makes the real one, which
//! the demo's chain has to accept. With the device's BIP 39 seed it also checks that the Zcash app
//! has the keys that the demo's virtual Keystone derives from it.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{exit, Command},
    time::Instant,
};

use hw_demo::{
    chain::Chain,
    device::Device,
    phone::{build, total, Phone, Prepared},
    tx::{Kind, Transaction},
    wire::{Draft, Request},
    Demo, Signer,
};
use serde_json::Value;
use ur_registry::{traits::RegistryItem, zcash::zcash_pczt::ZcashPczt};

/// host/serve.py's exit status when a request fails the Zcash app's checks.
const REFUSED: i32 = 3;

/// The way to the app.
struct Link {
    folder: PathBuf,
    command: Vec<String>,
}

impl Link {
    /// Has the app answer `request`. Returns its response, or `None` if the request failed its checks.
    fn ask(&self, name: &str, request: &[u8]) -> Option<Vec<u8>> {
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
    fn refuses(&self, name: &str, request: &Request) {
        assert!(self.ask(name, &request.encode()).is_none(), "{name} was not refused");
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

/// `request` with its transaction, or the notes that explain it, changed by `change`.
fn altered(request: &[u8], change: impl FnOnce(&mut Transaction, &mut [Draft])) -> Request {
    let Request::KeySwitch { transaction, mut joinsplits } =
        Request::decode(request).expect("the phone's request")
    else {
        panic!("not a key switch");
    };
    let mut transaction = Transaction::decode_unsigned(&transaction).expect("its transaction");
    change(&mut transaction, &mut joinsplits);
    Request::KeySwitch { transaction: transaction.encode(), joinsplits }
}

/// A key switch of the notes that `request` spends which pays `stranger` zatoshis to another wallet
/// and `fee` to the chain, and keeps the rest. Its parts agree, as in one that a wallet made.
/// `response` is the device's to the pairing.
fn paying(request: &[u8], response: &[u8], stranger: u64, fee: u64) -> Request {
    let Request::KeySwitch { transaction, joinsplits } =
        Request::decode(request).expect("the phone's request")
    else {
        panic!("not a key switch");
    };
    let (mut chain, mut phone, mut other) = (Chain::default(), Phone::default(), Phone::default());
    phone.accept_export(response).expect("the device's keys");
    let device = Device::from_seed(&[7; 32]).expect("another device");
    other.accept_export(&device.profile().encode()).expect("its keys");
    chain.mint("The request's notes", &joinsplits[0].inputs);
    phone.scan(&chain);
    let inputs: Vec<_> = phone.notes.unspent().cloned().collect();
    let outputs = [
        (joinsplits[0].outputs[0].0, total(&inputs) - stranger - fee),
        (other.old_address().expect("its address"), stranger),
    ];
    let fvk = phone.fvk().expect("the viewing key");
    let built = build(&fvk, &chain, &inputs, &outputs).expect("a JoinSplit");
    let kind = Transaction::decode_unsigned(&transaction).expect("its transaction").kind;
    let mut prepared = Prepared::new(&chain, built, inputs, kind, None);
    prepared.tx.fee = fee;
    Request::decode(&prepared.request()).expect("a request")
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
    let response = link.ask("pairing", &shown(&demo)).expect("the device paired");
    if let Some(seed) = seed {
        let keystone = Device::from_seed(&seed).expect("the virtual Keystone");
        assert_eq!(response, keystone.profile().encode(), "the app's keys are not a Keystone's");
        println!("   the app has the keys a Keystone has for its seed");
    }
    scan(&mut demo, response.clone());

    run(&mut demo, "key_switch");
    let request = shown(&demo);
    // Another device's key commitment: any 64 bytes that aren't this one's.
    let another = altered(&request, |transaction, _| {
        let Kind::KeySwitch { commitment, .. } = &mut transaction.kind else {
            panic!("not a key switch");
        };
        commitment[0] ^= 1;
    });
    link.refuses("another-commitment", &another);
    link.refuses("no-commitment", &altered(&request, |tx, _| tx.kind = Kind::Payment));
    // A SigHash is only as good as the transaction shown for it, which has to be the one the notes
    // make.
    link.refuses("another-fee", &altered(&request, |tx, _| tx.fee += 1));
    let balance = altered(&request, |tx, _| {
        tx.joinsplits[0].value_balance += 1;
        tx.fee += 1;
    });
    link.refuses("another-balance", &balance);
    link.refuses("another-output", &altered(&request, |tx, _| tx.joinsplits[0].outputs.swap(0, 1)));
    let nullifier = altered(&request, |tx, _| tx.joinsplits[0].nullifiers[0].0[0] ^= 1);
    link.refuses("another-nullifier", &nullifier);
    let twice = altered(&request, |tx, notes| {
        tx.joinsplits[0].nullifiers[1] = tx.joinsplits[0].nullifiers[0];
        notes[0].inputs[1] = notes[0].inputs[0].clone();
    });
    link.refuses("a-note-twice", &twice);
    // The user came to add a key, not to pay.
    link.refuses("a-payment", &paying(&request, &response, 1, 10_000));
    link.refuses("a-large-fee", &paying(&request, &response, 0, 100_001));

    let response = link.ask("key-switch", &request).expect("the device proved the key switch");
    scan(&mut demo, response);
    let switched = demo.snapshot()["wallet"]["switched"] == Value::Bool(true);
    println!("the demo chain accepted the key switch: {switched}");
    exit(i32::from(!switched));
}
