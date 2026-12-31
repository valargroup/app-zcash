"""Writes a copy of a Rust app's ELF for Speculos in which the app is already linked where it runs.
Runs in Ledger's image.

    relocated.py <app ELF> <copy>

A Rust app changes the addresses in its constants when it first starts, and writes them to its
flash. When a call to another app returns, Speculos maps the caller from its file again, and puts
back what the caller wrote to its flash only for a C app. So the Zcash app would crash after its
first call. On a device the flash stays as it is.
"""
import struct
import sys

from elftools.elf.elffile import ELFFile

# Where Speculos loads an app.
LOADED = 0x40000000


def main():
    source, copy = sys.argv[1:]
    image = bytearray(open(source, "rb").read())
    elf = ELFFile(open(source, "rb"))
    symbols = elf.get_section_by_name(".symtab")
    text = elf.get_section_by_name(".text")
    address = {name: symbols.get_symbol_by_name(name)[0]["st_value"] for name in (
        "_nvram", "_envram", "_nvram_prev_run", "_relocs", "_erelocs", "_rodata", "_erodata")}

    def at(where):
        """The file's offset of an address in flash."""
        return where - text["sh_addr"] + text["sh_offset"]

    # What link_pass_nvram does in the SDK's src.c, which then finds nothing left to do.
    for entry in range(address["_relocs"], address["_erelocs"], 8):
        where = struct.unpack_from("<I", image, at(entry))[0]
        if address["_rodata"] <= where < address["_erodata"]:
            value = struct.unpack_from("<I", image, at(where))[0]
            if address["_nvram"] <= value < address["_envram"]:
                struct.pack_into("<I", image, at(where), value - address["_nvram"] + LOADED)
    struct.pack_into("<I", image, at(address["_nvram_prev_run"]), LOADED)
    open(copy, "wb").write(image)


if __name__ == "__main__":
    main()
