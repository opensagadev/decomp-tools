"""The resource section: written as the original's build wrote it, and read back."""
import struct
import tempfile
import unittest
from pathlib import Path

from compare import resources
from compare.binary import PE
from compare.samples import pe_bytes

RVA = 0x1000


def executable(section):
    data = pe_bytes(section + bytes(-len(section) % 0x200))
    optional = 0x98
    struct.pack_into("<II", data, optional + 32, 0x1000, 0x200)
    struct.pack_into("<II", data, optional + 96 + 8 * 2, RVA, len(section))
    data[optional + 224:optional + 232] = b".rsrc\0\0\0"
    struct.pack_into("<I", data, optional + 224 + 36, 0x40000040)
    return data


class ResourceTests(unittest.TestCase):
    found = {(resources.ICON, 1, 0x409): b"icon", ("DATA", "__GDF_XML", 0x406): b"danish!",
             ("DATA", "__GDF_XML", 0x409): b"english", (resources.GROUP_ICON, 101, 0x409): b"group"}

    def load(self, data):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "probe.exe"
            path.write_bytes(data)
            return PE(path)

    def test_a_written_section_reads_back(self):
        self.assertEqual(resources.read(self.load(executable(resources.write(self.found, RVA)))), self.found)

    def test_names_stand_before_numbers_and_the_data_is_padded_with_text(self):
        section = resources.write(self.found, RVA)
        self.assertEqual(struct.unpack_from("<HH", section, 12), (1, 2))
        order = [section.index(data) for data in (b"danish!", b"english", b"icon", b"group")]
        self.assertEqual(order, sorted(order))
        self.assertIn(b"danish!Penglish", section)

    def test_the_section_ends_on_a_multiple_of_4(self):
        self.assertEqual(len(resources.write({(resources.MANIFEST, 1, 0x409): b"sixsix"}, RVA)) % 4, 0)

    def test_the_neutral_icon_group_is_the_one_of_the_builders_language(self):
        found = {**self.found, (resources.GROUP_ICON, 101, 0x809): b"british"}
        self.assertEqual(resources.with_neutral_copies(found, 0x809)[resources.GROUP_ICON, 101, 0x400], b"british")
        self.assertEqual(resources.with_neutral_copies(found, 0x809)["DATA", "__GDF_XML", 0x400], b"english")

    def test_named_resources_and_the_icon_get_a_neutral_copy(self):
        added = resources.with_neutral_copies(self.found).keys() - self.found.keys()
        self.assertEqual(added, {(resources.ICON, 1, 0x400), ("DATA", "__GDF_XML", 0x400),
                                 (resources.GROUP_ICON, 101, 0x400)})

    def test_finish_adds_the_manifest_and_updates_the_headers(self):
        with tempfile.TemporaryDirectory() as temp:
            path, manifest = Path(temp) / "probe.exe", Path(temp) / "probe.manifest"
            path.write_bytes(executable(resources.write(self.found, RVA) + bytes(0x800)))
            manifest.write_bytes(b"<one>\n<two>\n")
            resources.finish(path, manifest)
            pe = PE(path)
            found = resources.read(pe)
            self.assertEqual(found[resources.MANIFEST, 1, 0x409], b"<one>\r\n<two>")
            self.assertEqual(len(found), len(self.found) + 4)
            self.assertEqual(pe.directories[2][1], pe.sections[0]["virtual_size"])
            data = path.read_bytes()
            field = pe.pe_offset + 24 + 64
            self.assertEqual(struct.unpack_from("<I", data, field)[0], resources.checksum(data, field))

    def test_the_names_follow_their_type(self):
        found = {("DATA", "PICTURE", 0x409): b"a", ("RAW", "FILE", 0x409): b"b"}
        section = resources.write(found, RVA)
        order = [section.index(name.encode("utf-16-le")) for name in ("DATA", "PICTURE", "RAW", "FILE")]
        self.assertEqual(order, sorted(order))

    def test_an_icon_file_has_the_images_behind_its_table(self):
        entry = struct.pack("<BBBBHHIH", 16, 16, 0, 0, 1, 4, 4, 7)
        found = {(resources.GROUP_ICON, 101, 0x409): struct.pack("<HHH", 0, 1, 1) + entry, (resources.ICON, 7, 0x409): b"icon"}
        self.assertEqual(resources.icon_file(found, 101),
                         struct.pack("<HHH", 0, 1, 1) + entry[:12] + struct.pack("<I", 22) + b"icon")


if __name__ == "__main__":
    unittest.main()
