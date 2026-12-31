"""What a game with a symbol map tells the tools of this package, besides vc8/project.py.

config/symbols.csv      the symbol map (symbols.py)
config/layout-target.csv   the original's source files: start, end, compiland, inner_file, evidence, confidence
config/units.csv        what `unitmap` makes of it, and what `linkorder` follows
matching.json           the report of the game's match check
"""
from functools import cached_property

from compare.binary import COFF, ObjectAnalysis
import source.project
from vc8 import project

from . import symbols


class Game(project.Game):
    symbols = "config/symbols.csv"
    symbols_have_units = False  # whether that file has the column `unit`
    executable = None           # our linked program, absolute; its .map file stands beside it
    executable_has_resources = True  # False: it never has any. Else one without them is an unfinished link, and not measured
    provisional = "original_"   # starts the names that `unmapped` gives to what only the linker names

    # the original's link
    libraries = {}              # {static library: address where its code starts}, in link order
    vendored_library = None     # the one of them that holds the sources below `vendored`
    # archives of the compiler and the SDKs whose data the map may place, as archive_path() takes them
    library_data = ("libcmt.lib", "libcpmt.lib", "dxsdk/DxErr9.lib", "dxsdk/dxguid.lib", "dxsdk/dinput8.lib",
                    "dxsdk/dsound.lib", "dxsdk/d3d9.lib", "dxsdk/d3dx9.lib", "dxsdk/XInput.lib", "platformsdk/Uuid.Lib")

    not_linked = ()             # folders below src/ that the original does not have
    other_port_only = ()        # folders of another port's src/ without a counterpart here (`unitmap --other`)

    def inventory(self):
        """Every row of the symbol map."""
        return symbols.load(self.root / self.symbols, self.symbols_have_units)

    def program(self):
        """The original program, a compare.binary.PE. ValueError or OSError when it is missing or another one."""
        raise NotImplementedError

    def text_range(self):
        """(start, end) of the original's code; needs no original."""
        raise NotImplementedError

    def object_path(self, unit):
        """Where the build puts the object of `unit`, a path relative to the checkout."""
        raise NotImplementedError

    @cached_property
    def unit_statics(self):
        return symbols.unit_statics(self.inventory())

    def built_units(self):
        """({unit: its object}, [units without one]) of everything the original has too."""
        units = [unit for unit in source.project.units() if not unit.startswith(self.not_linked)]
        units += [path.relative_to(self.root).as_posix() for path in self.vendored_units()]
        objects, missing = {}, []
        for unit in units:
            path = self.object_path(unit)
            if path.is_file():
                objects[unit] = ObjectAnalysis(symbols.localize(COFF(path), unit, self.unit_statics))
            else:
                missing.append(unit)
        return objects, missing

    def library_files(self):
        """The import and static libraries the program is linked with."""
        return []

    def library_entries(self):
        """[{"archive", "index", "symbols"}] of the archive members that the original contains."""
        return []

    def archive_path(self, archive):
        """The file of an archive: `dxsdk/NAME`, `platformsdk/NAME`, or NAME for one of the compiler's. ValueError
        when it is missing; `unmapped` then places nothing of it."""
        raise ValueError(f"{type(self).__name__} does not say where {archive} is")

    def library_member_path(self, archive, index, body=None):
        """A file with one member of an archive. `body`: its content, when the caller has it."""
        raise NotImplementedError

    def area_of(self, address):
        """The folder of src/ that the code around `address` belongs to, for a source file without a known name."""
        return "unknown"

    def unity_start(self, unit, low, start):
        """(start, confidence or None) of `unit`, a source file that includes others. `start` is its first function;
        a game that knows better gives an address from `low` on."""
        return start, None

    def unit_markers(self, functions):
        """({address: helper functions that stand there}, whether they come from the original), see compare/units.py."""
        from . import unitmap
        return unitmap.markers(functions), True
