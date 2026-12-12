"""Common-built PCZTs for the optional end-to-end proof check."""

import json
import os
from pathlib import Path

from application_client.pczt import PcztIronwoodAction, PcztIronwoodBundle, PcztOrchardAction, PcztOrchardBundle


def withdrawal(name):
    bundle = json.loads(Path(__file__).with_suffix(".json").read_text())[name]
    ironwood = name == "ironwood_restricted"
    action_type = PcztIronwoodAction if ironwood else PcztOrchardAction
    bundle_type = PcztIronwoodBundle if ironwood else PcztOrchardBundle
    path = "m/32'/1'/0'" if name == "testnet" else "m/32'/133'/0'"
    actions = [
        action_type(signing_path=path, **{k: bytes.fromhex(v) if isinstance(v, str) else v for k, v in action.items()})
        for action in bundle["actions"]
    ]
    return bundle_type(actions, bundle["flags"], bundle["value_balance"], bytes.fromhex(bundle["anchor"]))


def save_signatures(name, signatures):
    """Hand emulator signatures to the host prover when requested."""
    directory = os.environ.get("V7_SIGNATURE_DIR")
    if directory:
        (Path(directory) / f"{name}.json").write_text(json.dumps([s.hex() for s in signatures]))
