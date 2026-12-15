import struct

import pytest
from application_client.zcash_bonsai import top_tree
from application_client.zcash_command_sender import CLA, P1, Errors, GetVkMode, InsType, ZcashCommandSender
from ragger.bip import pack_derivation_path
from ragger.error import ExceptionRAPDU

from .testnet_vectors import BONSAI_PUBLIC_KEY_0_0, BONSAI_PUBLIC_KEY_1_0, UFVK_ACCOUNT_0, UFVK_ACCOUNT_1


def start(client, *, account=0, approve=True):
    data = pack_derivation_path(f"m/32'/1'/{account}'") + pack_derivation_path(f"m/44'/1'/{account}'")
    with client.backend.exchange_async(cla=CLA, ins=InsType.GET_VK, p1=P1.P1_GET_VK_FIRST, p2=GetVkMode.ACCOUNT, data=data):
        client.review_export(approve)
    data = client.backend.last_async_response.data
    client.stream_id = data[12:28]
    client.page = 1
    return data[:12] + data[28:]


def more(client, mode=GetVkMode.ACCOUNT):
    data = client.stream_id + bytes([client.page])
    client.page += 1
    return client.backend.exchange(cla=CLA, ins=InsType.GET_VK, p1=P1.P1_GET_VK_CONTINUE, p2=mode, data=data).data


@pytest.mark.parametrize("path", ["m/44'/1'/1'", "m/44'/133'/0'"])
def test_export_rejects_other_account_or_network_before_review(backend, path):
    data = pack_derivation_path("m/32'/1'/0'") + pack_derivation_path(path)
    with pytest.raises(ExceptionRAPDU) as error:
        backend.exchange(cla=CLA, ins=InsType.GET_VK, p1=P1.P1_GET_VK_FIRST, p2=GetVkMode.ACCOUNT, data=data)
    assert error.value.status == Errors.SW_INVALID_TRANSACTION


@pytest.fixture
def review_pages(backend, monkeypatch):
    pages = []
    compare = backend.compare_screen_with_text

    def capture(pattern):
        events = backend.get_current_screen_content()["events"]
        page = " ".join(" ".join(event["text"] for event in events).split())
        if page and (not pages or pages[-1] != page):
            pages.append(page)
        return compare(pattern)

    monkeypatch.setattr(backend, "compare_screen_with_text", capture)
    return pages


@pytest.mark.parametrize(
    ("account", "label", "viewing_key", "public_key"),
    [
        (0, "1st Account", UFVK_ACCOUNT_0, BONSAI_PUBLIC_KEY_0_0),
        (1, "2nd Account", UFVK_ACCOUNT_1, BONSAI_PUBLIC_KEY_1_0),
    ],
    ids=["first-account", "second-account"],
)
def test_one_review_exports_account_and_first_key(backend, review_pages, account, label, viewing_key, public_key):
    client = ZcashCommandSender(backend)
    data = start(client, account=account)
    text = " ".join(review_pages)
    assert label in text
    assert "First receiving address" in text
    assert data[:12] == struct.pack(">III", 1, account, 0)
    size = int.from_bytes(data[12:14], "big")
    while len(data) < size + 14:
        data += more(client)
    assert data[14:].decode() == viewing_key
    leaves = b"".join(more(client) for _ in range(43))
    assert len(leaves) == 512 * 20
    key = more(client)
    assert len(key) == 212
    backend.wait_for_text_on_screen("Keys shared")
    assert key[:40] == public_key
    top_tree(key[:40], [leaves[i : i + 20] for i in range(0, len(leaves), 20)], [key[i : i + 20] for i in range(40, 180, 20)])


def test_sdk_events_preserve_export_until_app_cancels(backend):
    client = ZcashCommandSender(backend)
    start(client)
    client.get_app_and_version()
    assert more(client)

    # The SDK rejects the missing data byte before the app sees the version command.
    with pytest.raises(ExceptionRAPDU) as error:
        backend.exchange_raw(bytes([CLA, InsType.GET_VERSION, 0, 0, 1]))
    assert error.value.status == Errors.SW_WRONG_APDU_LENGTH
    assert more(client)

    client.get_version()
    with pytest.raises(ExceptionRAPDU) as error:
        more(client)
    assert error.value.status == Errors.SW_BAD_STATE
    backend.wait_for_home_screen()


@pytest.mark.parametrize("interrupt", ["version", "mode", "standalone", "wrong stream", "repeated page"])
def test_export_is_bound_to_one_stream(backend, interrupt):
    client = ZcashCommandSender(backend)
    start(client)
    if interrupt == "version":
        client.get_version()
    else:
        with pytest.raises(ExceptionRAPDU):
            if interrupt == "wrong stream":
                client.stream_id = bytes(16)
                more(client)
            elif interrupt == "repeated page":
                more(client)
                client.page -= 1
                more(client)
            elif interrupt == "mode":
                more(client, GetVkMode.UFVK)
            else:
                client.bonsai_top_leaves()
    with pytest.raises(ExceptionRAPDU) as error:
        more(client)
    assert error.value.status == Errors.SW_BAD_STATE
    backend.wait_for_home_screen()


@pytest.mark.parametrize("combined", [True, False])
def test_declined_export(backend, combined):
    client = ZcashCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as error:
        if combined:
            start(client, approve=False)
        else:
            client.bonsai_key_setup(0, 0, approve=False)
    assert error.value.status == Errors.SW_DENY


@pytest.mark.parametrize("combined", [True, False])
def test_buttons_during_key_preparation(device, backend, combined):
    if not device.is_nano:
        pytest.skip("Only Nano devices have navigation buttons")

    client = ZcashCommandSender(backend)
    if combined:
        data = start(client)
        size = int.from_bytes(data[12:14], "big")
        while len(data) < size + 14:
            data += more(client)
    else:
        client.bonsai_key_setup(0, 0)

    for page in range(43):
        if combined:
            more(client)
        else:
            client.bonsai_top_leaves()
        if page == 4:
            # The old Confirm screen could still navigate back into the review here.
            backend.wait_for_text_on_screen("Preparing key")
            backend.both_click()
            for _ in range(5):
                backend.left_click()
            backend.right_click()
            backend.wait_for_text_on_screen("Preparing key")

    key = more(client) if combined else client.bonsai_key().data
    assert key[:40] == BONSAI_PUBLIC_KEY_0_0
    backend.wait_for_home_screen()


def test_viewing_key_progress(device, backend):
    client = ZcashCommandSender(backend)
    data = pack_derivation_path("m/32'/1'/0'") + pack_derivation_path("m/44'/1'/0'")
    with backend.exchange_async(cla=CLA, ins=InsType.GET_VK, p1=P1.P1_GET_VK_FIRST, p2=GetVkMode.UFVK, data=data):
        client.review_export()
    first = backend.last_async_response.data
    if device.is_nano:
        backend.both_click()
        backend.left_click()
        backend.right_click()
    backend.wait_for_text_on_screen("Exporting viewing key")
    last = backend.exchange(cla=CLA, ins=InsType.GET_VK, p1=P1.P1_GET_VK_CONTINUE, p2=GetVkMode.UFVK, data=b"")
    assert (first + last.data)[2:].decode() == UFVK_ACCOUNT_0


def advance_ticks(backend, count):
    backend.pause_ticker()
    try:
        for _ in range(count):
            backend.send_tick()
    finally:
        backend.resume_ticker()


@pytest.mark.parametrize("pages", [0, 22, 44], ids=["first reply", "mid tree", "before key"])
def test_abandoned_export_needs_new_approval(backend, pages):
    client = ZcashCommandSender(backend)
    start(client)
    if pages:
        advance_ticks(backend, 160)
        for _ in range(pages):
            more(client)
        advance_ticks(backend, 160)
        backend.wait_for_text_on_screen("Preparing key")
        advance_ticks(backend, 140)
    else:
        advance_ticks(backend, 300)
    backend.wait_for_home_screen()
    with pytest.raises(ExceptionRAPDU) as error:
        more(client)
    assert error.value.status == Errors.SW_BAD_STATE
    start(client)
    assert more(client)
    client.get_version()
    backend.wait_for_home_screen()


def test_abandoned_standalone_setup(backend):
    client = ZcashCommandSender(backend)
    client.bonsai_key_setup(0, 0)
    advance_ticks(backend, 300)
    backend.wait_for_home_screen()
    with pytest.raises(ExceptionRAPDU) as error:
        client.bonsai_top_leaves()
    assert error.value.status == Errors.SW_BAD_STATE


def test_malformed_continuation_clears_review(backend):
    client = ZcashCommandSender(backend)
    start(client)
    with pytest.raises(ExceptionRAPDU):
        backend.exchange(cla=CLA, ins=InsType.GET_VK, p1=P1.P1_GET_VK_CONTINUE, p2=GetVkMode.ACCOUNT, data=b"")
    backend.wait_for_home_screen()
    with pytest.raises(ExceptionRAPDU) as error:
        more(client)
    assert error.value.status == Errors.SW_BAD_STATE


def test_standalone_review_names_only_the_receiving_key(backend, device, review_pages):
    client = ZcashCommandSender(backend)
    client.bonsai_key_setup(1, 7)
    text = " ".join(review_pages)
    assert "2nd Account" in text
    assert "External index 7" in text
    if device.touchable:
        assert "This lets the connected wallet prepare a receiving address." in text
    client.get_version()
    backend.wait_for_home_screen()
