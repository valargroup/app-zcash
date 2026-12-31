"""Testnet vectors for the Speculos default seed, printed by `tests/testnet-vectors` (not read back from the device).

Regenerate outside the repository: cargo run --manifest-path <repo>/tests/testnet-vectors/Cargo.toml --target <host triple>
"""

# pylint: disable=C0301

UFVK_ACCOUNT_0 = "uviewtest1rj0v4x3k66r0jrcvdlwxfqszzuz7jqym5auuagdtkdrk543jsw9kf8rhvp4zckjf6uevx3gg2egerw59vj60fgd8ygpca5etgjqlvudfd0pdt02sh22dl8dqd2tyy99s5my2awd2zmvtuh9ngqh9utnhyklcmcunxlsjchnal08sr6l52rrr89myv383pp7hu89sjvfxfs2x7kna5heu6557s7pqqse58v8q8fkwx8vayrrv9dpyrxg7j2cf0v3krwnfl6nsgxglj494eg0fzdpayd280jlmwy4mw78u"  # noqa: E501
UFVK_ACCOUNT_1 = "uviewtest1vf5ernpkrmzmy3yl2fpqe8tkyfmvdcputmthvvjdc27jy94k0v5377jujn3r722w7j24kd6yhkq5xdz45v5srk0swfgnthhuzrperc76u5tmkk42xps30fhhcxyy7ldafhm9p593fjqknz7pgr4lgwlv7h2scm40587975tlr9gulgu7fcy9060cxx96mqjvvlc44aak5j9dll7ee2ckz2w6su45e9tzamr7dca3mnqfgfh84eekcu7wq7pjl60qzs56w00pya3tkyxqz4fyyssudhsj5phq5y5zsrrx"  # noqa: E501
UADDRESS_ACCOUNT_0 = "utest1e837rlupuxvv90arma76yrw0u6gt750j53zq9g9p2xw3pwz879g38qs89e5fzaj62mpqu8568hw3tspnscx5znceg4kzlygq0studgr7"  # noqa: E501
ORCHARD_RAW_ADDRESS_ACCOUNT_0 = bytes.fromhex(
    "668dde16ab04dcdb90f4898ab2dbc96caca2f8382ce5c70499113cc1788ed2c4cf28d9b7ad385724446d01"
)
ORCHARD_INTERNAL_RECIPIENT_ACCOUNT_0 = bytes.fromhex(
    "8e78769368fbd92d3945165ddf71059b3d6234976e225467e2e7bfd99cbae66ad56168ba155c9085d9e630"
)
ORCHARD_FVK_ACCOUNT_0 = bytes.fromhex(
    "14d16ccfe694a9ea58426675dda627d9b89cd316037208d9f2413bbb42fa3b01071ae48e470edc0981b6a53823683ac4"
    "fd6946ee042bcfa032463fa580d86b0d5a0f9aede5be97d5fe59496214dddadbe134227662188841ecdf3bc2c621851f"
)

ORCHARD_SPEND_RHO = bytes.fromhex("06" + "00" * 31)
ORCHARD_SPEND_RSEED = bytes.fromhex("1a" + "00" * 31)
ORCHARD_RSEED = bytes.fromhex("2e" + "00" * 31)
ORCHARD_RCV = bytes.fromhex("42" + "00" * 31)
ORCHARD_ALPHA = (1).to_bytes(32, byteorder="little")
ORCHARD_SPEND_VALUE = 300000
ORCHARD_NULLIFIER = bytes.fromhex("51dded408d568e03e7ee2087c3b86f8eeaabaf6dbb6823960582f8a1aedac839")
ORCHARD_CMX = bytes.fromhex("c6f89cc4a83532d5721de540d55d1a47bd3ea192bb80ffd9bbbeb871e0c7932c")
ORCHARD_CV_NET = bytes.fromhex("00b3324110776396d31646041679fd6530d57c353c6be0a93a0cd55b30aa6d8b")
ORCHARD_RK_ALPHA_1 = bytes.fromhex("8d5666ff8b62c0eec61a95c6dd9182e1f5d8d3b79062313965405b4909174918")
# The standalone fixture's anchor: the device cannot relate an anchor to a note.
ORCHARD_ANCHOR = bytes.fromhex("699c780066f179ff12b26a5ec5b1af3d418eb0eadec3d3b18f10c91d97b33109")

# The wallet's Bonsai keys, printed by `tests/bonsai-vectors`.
BONSAI_PUBLIC_KEY_0_0 = bytes.fromhex("a780be4c0c6bad1c452fabf05f6fa729ae0733902ae7ee94d2f5bde5f7ca46ac112af12388cc6847")
BONSAI_PUBLIC_KEY_0_1 = bytes.fromhex("6b4888e5f0d814a178a0b4995efa4044071fd1f451dc458e133f6ab8d0ccf03114c5af29366de5ec")
BONSAI_PUBLIC_KEY_0_2147483646 = bytes.fromhex("89834fe4e63fde151fa07bfffe27de3098a7ef30d7c347f3d518b5f9056b7232db7afd8ba6b76193")
BONSAI_PUBLIC_KEY_0_2147483647 = bytes.fromhex("b0b67c2e12c379a175d98432712cabde4586a09bf23b42c17041fd2307948b0b37fe2077d3ecd1ea")
BONSAI_PUBLIC_KEY_1_0 = bytes.fromhex("aaa9bc3ca76b356069088dc2b00cd15c99cc4351e78d97078cd1636e3c5ff40799942c9a67521108")
