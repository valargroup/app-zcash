//! The wallet's side of a key switch with the Ledger apps, and of payments after it: Vizor's key
//! switch demo, with its phone and its chain, which takes the two apps for a Keystone.
//!
//!   hinoki-phone [--payments] [--seed <hex>] <folder> <command to carry a request to the apps>...
//!
//! The demo's phone shows a request as QR codes. This reads the payload back out of them, has the
//! command (host/serve.py) carry what the apps need of it to them, and shows the phone their answer
//! as a Keystone would. It pairs, and pays with notes that another wallet sent to the new addresses.
//! Then it tries key switches that the Zcash app must refuse. It makes one of the old Ironwood notes
//! that also pays someone, and another of the old Orchard notes, and pays with what they moved. The
//! SigHash that the Zcash app works out has to be the demo's each time, and the demo's chain has to
//! accept each transaction. With `--payments` it stops before the key switches, whose proofs take long.
//! With the device's BIP 39 seed it also checks that the Zcash app has the keys, and makes the
//! signatures, that the demo's virtual Keystone makes from it.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{exit, Command},
    time::Instant,
};

use hw_demo::{phone::Phone, Demo, Signer};
use key_switch::{
    config::BONSAI_PROFILE,
    device::{Device, KeySwitchProver},
    tx::Transaction,
    wire::{note_bytes, Draft, OrchardNotes, Request, Response},
};
use orchard::{
    hardware_wallet::{KeyCommitmentExtra, KeyCommitmentTrapdoor},
    keys::{FullViewingKey, Scope, SpendingKey},
    Address,
};
use serde_json::Value;
use ur_registry::{traits::RegistryItem, zcash::zcash_pczt::ZcashPczt};

/// host/serve.py's exit status when a request fails the Zcash app's checks.
const REFUSED: i32 = 3;
/// Bytes of a Bonsai public key.
const PUBLIC_KEY_BYTES: usize = BONSAI_PROFILE.public_key_bytes;
/// The Zcash app's request to prepare a key switch.
const PREPARE: &[u8] = &[0];
/// The extension block of an output to a unified address that also has a transparent and a Sapling
/// receiver, from ZIP 316's test vectors: a tag, the length, and each one's typecode and bytes.
const OTHER_RECEIVERS: &str = "0241\
    00cad268758c5e71493066446b98e71df9d1d6a5ca\
    029f6e0bf90a18fc0b9b83ae9f23ad4358648638482b5def8975635b66fd8a708335f9235a3186ec0f033f84";

/// The way to the app.
struct Link {
    folder: PathBuf,
    command: Vec<String>,
}

impl Link {
    /// Has the app answer `request`, for a transaction with this SigHash if one is given. Returns its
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

/// A transaction to approve, as the Zcash app takes it: the notes it is made from.
#[derive(Clone)]
struct Notes {
    is_key_switch: bool,
    expiry_height: u32,
    /// Each JoinSplit, with the payload's hash and the extension block of each output.
    joinsplits: Vec<(Draft, Vec<([u8; 32], Vec<u8>)>)>,
    orchard: Vec<OrchardNotes>,
    /// The SigHash that the demo has for it.
    sighash: [u8; 32],
}

impl Notes {
    /// Those of the phone's `request`.
    fn new(request: &[u8]) -> Self {
        let (is_key_switch, transaction, drafts, orchard) =
            match Request::decode(request).expect("the phone's request") {
                Request::KeySwitch { transaction, joinsplits, orchard } => {
                    (true, transaction, joinsplits, orchard)
                }
                Request::Payment { transaction, joinsplits } => {
                    (false, transaction, joinsplits, Vec::new())
                }
                Request::Export => panic!("not a transaction"),
            };
        let transaction =
            Transaction::decode_unsigned(&transaction, is_key_switch).expect("its transaction");
        let hashes = transaction.joinsplits.iter().map(|joinsplit| {
            let hashes = joinsplit.outputs.iter().map(|output| output.payload.hash().0);
            hashes.map(|hash| (hash, Vec::new())).collect()
        });
        Self {
            is_key_switch,
            expiry_height: transaction.expiry_height,
            joinsplits: drafts.into_iter().zip(hashes).collect(),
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

    /// The same with the payees' unified addresses in full. `own` is the viewing key of the wallet's
    /// addresses.
    fn in_full(&self, own: &FullViewingKey) -> Self {
        self.with(|notes| {
            for (draft, extras) in &mut notes.joinsplits {
                for ((address, value, ..), (_, extensions)) in draft.outputs.iter().zip(extras) {
                    if *value > 0 && own.scope_for_address(address).is_none() {
                        *extensions = hex::decode(OTHER_RECEIVERS).expect("the receivers");
                    }
                }
            }
        })
    }

    /// The request's bytes, as docs/APDU.md lays them out.
    fn encode(&self) -> Vec<u8> {
        let mut request = vec![if self.is_key_switch { 3 } else { 1 }];
        request.extend(self.expiry_height.to_le_bytes());
        request.push(self.joinsplits.len() as u8);
        for (Draft { inputs, outputs }, extras) in &self.joinsplits {
            request.extend([inputs.len() as u8, outputs.len() as u8]);
            request.extend(inputs.iter().flat_map(note_bytes));
            for ((address, value, rseed, memo, _), (payload_hash, extensions)) in
                outputs.iter().zip(extras)
            {
                request.extend(address.to_raw_address_bytes());
                request.extend(value.to_le_bytes());
                request.extend(rseed);
                request.extend(payload_hash);
                request.push(extensions.len() as u8);
                request.extend(extensions);
                // Without the zeros that fill it up, and with no bytes for ZIP 302's empty one.
                let len = memo.iter().rposition(|&byte| byte != 0).map_or(0, |last| last + 1);
                let memo = if memo[..len] == [0xf6] { &[] } else { &memo[..len] };
                request.extend((memo.len() as u16).to_le_bytes());
                request.extend(memo);
            }
        }
        if self.is_key_switch {
            request.push(self.orchard.len() as u8);
            request.extend(self.orchard.iter().flatten().flat_map(note_bytes));
        }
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

/// Stands where a payment, which has no such proof, would have the virtual Keystone make one.
struct NoProver;

impl KeySwitchProver for NoProver {
    fn prove(
        &self,
        _: &SpendingKey,
        _: &KeyCommitmentExtra,
        _: &KeyCommitmentTrapdoor,
        _: &[u8; 32],
    ) -> Result<Vec<u8>, String> {
        Err("a payment has no key switch proof".into())
    }
}

/// A device that pays: the way to it, its Bonsai public key, and the virtual Keystone with its seed if
/// that is known.
struct Payer<'a> {
    link: &'a Link,
    public_key: &'a [u8; PUBLIC_KEY_BYTES],
    own: &'a FullViewingKey,
    keystone: Option<&'a Device>,
}

impl Payer<'_> {
    /// Has the app approve and sign the payment that the phone shows, whose signature has to be the one
    /// a Keystone makes, and shows it the answer.
    fn signs(&self, demo: &mut Demo, name: &str) {
        let request = shown(demo);
        let notes = Notes::new(&request).in_full(self.own);
        let signature = self
            .link
            .ask(name, &notes.encode(), Some(notes.sighash))
            .expect("the device signed the payment");
        let response = Response::Payment { public_key: *self.public_key, signature }.encode();
        if let Some(keystone) = self.keystone {
            let expected = keystone.answer(&request, &NoProver).expect("a payment").response;
            assert!(response == expected, "the app's signature is not a Keystone's");
            println!("   the app made the signature a Keystone makes with its seed");
        }
        self.sends(demo, name, response);
    }

    /// Has the app approve the key switch that the phone shows and the proof app prove it, and shows it
    /// the answer.
    fn switches(&self, demo: &mut Demo, name: &str) {
        let notes = Notes::new(&shown(demo)).in_full(self.own);
        let auth_proof = self
            .link
            .ask(name, &notes.encode(), Some(notes.sighash))
            .expect("the device proved the key switch");
        self.sends(demo, name, Response::KeySwitch { auth_proof }.encode());
    }

    /// Shows the phone `response`, with which the demo chain has to accept its transaction.
    fn sends(&self, demo: &mut Demo, name: &str, response: Vec<u8>) {
        let height = |demo: &Demo| demo.snapshot()["chain"]["height"].as_u64().expect("a height");
        let before = height(demo);
        scan(demo, response);
        assert!(height(demo) > before, "{name} is not on the demo chain");
        println!("the demo chain accepted {name}");
    }
}

/// Pays with notes that another wallet sends to the new addresses, and tries payments that the app
/// must refuse. `key_switch` is a request for one, whose notes are at the old addresses.
fn payments(payer: &Payer<'_>, demo: &mut Demo, phone: &Phone, key_switch: &Notes) {
    // Four notes of 1 ZEC pay 3, with change.
    run(demo, "small_notes:5");
    run(demo, "pay_bob_3");
    payer.signs(demo, "payment-5x5");

    run(demo, "small_notes:2");
    run(demo, "pay_small:2");
    let request = Notes::new(&shown(demo));
    let refuses = |name: &str, change: &dyn Fn(&mut Notes)| {
        payer.link.refuses(&format!("payment-{name}"), &request.with(change));
    };
    refuses("of-a-note-twice", &|notes| notes.joinsplits.push(notes.joinsplits[0].clone()));
    refuses("with-a-large-fee", &|notes| notes.joinsplits[0].0.outputs[0].1 -= 500_000);
    refuses("of-more-than-its-notes", &|notes| notes.joinsplits[0].0.outputs[0].1 += 100_000);
    refuses("of-old-notes", &|notes| {
        let old = &key_switch.joinsplits[0].0.inputs;
        notes.joinsplits[0].0.inputs = vec![old[0], old[1]];
    });
    refuses("with-an-address-for-an-empty-output", &|notes| {
        notes.joinsplits[0].1[1].1 = hex::decode(OTHER_RECEIVERS).expect("the receivers");
    });
    // The review leaves change out, so nothing would show the memo.
    refuses("with-a-memo-on-change", &|notes| {
        let change = &mut notes.joinsplits[0].0.outputs[1];
        change.0 = payer.own.address_at(0u32, Scope::Internal);
        change.3[..6].copy_from_slice(b"hidden");
    });
    refuses("that-is-a-key-switch", &|notes| notes.joinsplits = key_switch.joinsplits.clone());
    payer.link.refuses("a-key-switch-that-is-a-payment", &request.with(|notes| notes.is_key_switch = true));

    if payer.keystone.is_some() {
        // One that pays the wallet's own address too, which the review says. Then one that only moves
        // its notes, whose change the review shows for once.
        let own = phone.new_address(0).expect("its address");
        let to_self = request.with(|notes| {
            let outputs = &mut notes.joinsplits[0].0.outputs;
            outputs[0].1 -= 1;
            (outputs[1].0, outputs[1].1) = (own, 1);
        });
        let moving = request.with(|notes| {
            notes.joinsplits[0].0.outputs[0].0 = payer.own.address_at(0u32, Scope::Internal);
        });
        for (name, notes) in [("payment-to-itself", to_self), ("payment-to-change", moving)] {
            payer.link.ask(name, &notes.encode(), None).expect("the device signed the payment");
        }
    }
    payer.signs(demo, "payment-2x2");

    // Six notes take two JoinSplits.
    run(demo, "small_notes:2");
    run(demo, "small_notes:2");
    run(demo, "pay_all");
    payer.signs(demo, "payment-of-6-notes");
}

fn main() {
    let mut args: Vec<String> = env::args().skip(1).collect();
    let only_payments = args.first().map(String::as_str) == Some("--payments");
    args.drain(..usize::from(only_payments));
    let seed = (args.first().map(String::as_str) == Some("--seed"))
        .then(|| hex::decode(args.drain(..2).nth(1).expect("a seed")).expect("a seed in hex"));
    if args.len() < 2 {
        eprintln!("usage: hinoki-phone [--payments] [--seed <hex>] <folder> <command>...");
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
    let keystone = seed.map(|seed| Device::from_seed(&seed).expect("the virtual Keystone"));
    if let Some(keystone) = &keystone {
        assert_eq!(response, keystone.profile().encode(), "the app's keys are not a Keystone's");
        println!("   the app has the keys a Keystone has for its seed");
    }
    scan(&mut demo, response.clone());
    let mut phone = Phone::default();
    phone.accept_export(&response).expect("the device's keys");
    let new = phone.profile().expect("the device's keys").new_fvk().clone();

    run(&mut demo, "key_switch");
    let request = Notes::new(&shown(&demo));
    demo.run("phone_cancel");
    let payer = Payer { link: &link, public_key: &public_key, own: &new, keystone: keystone.as_ref() };
    payments(&payer, &mut demo, &phone, &request);
    if only_payments {
        return;
    }

    run(&mut demo, "key_switch");
    let request = Notes::new(&shown(&demo));
    let refuses = |name: &str, change: &dyn Fn(&mut Notes)| link.refuses(name, &request.with(change));
    refuses("a-note-twice", &|notes| notes.joinsplits[1] = notes.joinsplits[0].clone());
    refuses("a-large-fee", &|notes| notes.joinsplits[0].0.outputs[0].1 -= 500_000);
    refuses("a-memo-on-change", &|notes| notes.joinsplits[0].0.outputs[0].3[..6].copy_from_slice(b"hidden"));
    demo.run("phone_cancel");

    run(&mut demo, "pay_and_switch");
    let paying = Notes::new(&shown(&demo));
    let old_address = phone.old_address().expect("the old address");
    link.refuses("a-payment-to-an-old-address", &paying.with(|notes| {
        notes.joinsplits[0].0.outputs[0].0 = old_address;
    }));
    payer.switches(&mut demo, "payment-and-key-switch");
    // What is left at the old addresses, the Orchard notes.
    run(&mut demo, "key_switch");
    let orchard = Notes::new(&shown(&demo));
    let notes = orchard.orchard.first().expect("the demo's wallet has old Orchard notes");
    // The app can't know that the Ironwood notes are spent by now.
    link.refuses("both-pools", &request.with(|both| {
        both.orchard.push(*notes);
        both.joinsplits[0].0.outputs[0].1 += notes.iter().map(|note| note.value().inner()).sum::<u64>();
    }));
    let refuses = |name: &str, change: &dyn Fn(&mut Notes)| link.refuses(name, &orchard.with(change));
    refuses("an-orchard-note-twice", &|notes| notes.orchard[0][1] = notes.orchard[0][0]);
    refuses("too-many-proofs", &|notes| notes.orchard = vec![notes.orchard[0]; 3]);
    refuses("a-payment-with-orchard-notes", &|notes| {
        let outputs = &mut notes.joinsplits[0].0.outputs;
        outputs[0].1 -= 1;
        (outputs[1].0, outputs[1].1) = (stranger(), 1);
    });
    payer.switches(&mut demo, "key-switch");
    assert_eq!(demo.snapshot()["wallet"]["switched"], Value::Bool(true));
    run(&mut demo, "pay_bob_3");
    payer.signs(&mut demo, "payment-of-moved-notes");
}
