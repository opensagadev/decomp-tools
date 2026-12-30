from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from compare import elf

GOT = "call here\nhere: pop %ebx\naddl $_GLOBAL_OFFSET_TABLE_+(.-here), %ebx\n"
FUNCTION = """
.section .text.{name},"ax",@progbits
{scope}
.type {name}, @function
{name}:
{code}
ret
.size {name}, .-{name}
"""


def function(name, code, local=False):
    return FUNCTION.format(name=name, scope=f".local {name}" if local else f".globl {name}",
                           code=code.replace("here", f".Lhere_{name}"))


def text(name, value):
    return f'.section .rodata.str1.1,"aMS",@progbits,1\n{name}: .string "{value}"\n'


def variable(name, value, local=True):
    scope = "" if local else f".globl {name}"
    return f".data\n{scope}\n.type {name}, @object\n.size {name}, 4\n{name}: .long {value}\n"


@unittest.skipUnless(shutil.which("as") and shutil.which("ld"), "needs GNU binutils")
class CompareTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def objects(self, name, *sources):
        paths = []
        for i, source in enumerate(sources):
            paths.append(self.folder / f"{name}{i}.o")
            subprocess.run(["as", "--32", "-mrelax-relocations=no", "-o", paths[-1]],
                           input=source, text=True, check=True)
        return paths

    def compare(self, original, ours):
        """{function: what differs} of the sources of the original, linked, against the objects of ours."""
        library = self.folder / "original.so"
        # A PLT, which every real library has.
        objects = self.objects("original", *original, function("plt", f"{GOT}call outside@PLT"))
        subprocess.run(["ld", "-m", "elf_i386", "-shared", "-z", "notext", "-o", library, *objects], check=True)
        rows = elf.compare(elf.Elf(library), [elf.Elf(o) for o in self.objects("ours", *ours)])
        self.shown = {s.name: str(difference) for s, difference in rows}
        return {s.name: difference and difference.kind for s, difference in rows if s.name != "plt"}

    def test_variables_and_literals(self):
        def source(value, string, other="other"):
            return (text(".LC0", string) + variable("number", value) + f".type pointer, @object\n.size pointer, 8\n"
                    f"pointer: .long .LC0, {other}\n" + variable("other", 5) + ".type gone, @object\n.size gone, 0\n")
        library = self.folder / "data.so"
        subprocess.run(["ld", "-m", "elf_i386", "-shared", "-z", "notext", "-o", library,
                        *self.objects("original", source(1, "hello"), variable("alone", 7),
                                      function("plt", f"{GOT}call outside@PLT"))], check=True)

        def compare(*ours):
            rows, literals = elf.compare_data(elf.Elf(library), [elf.Elf(o) for o in self.objects("ours", *ours)])
            return {s.name: (reason and reason.kind, percent) for s, reason, percent in rows}, sum(size for _, size in literals)
        # The strings stay where they are, so their place differs from the original's once another one stands in front.
        same = (text(".LC9", "in front") + source(1, "hello"), variable("alone", 7))
        exact = (None, 100.0)
        self.assertEqual(compare(*same), ({name: exact for name in ("number", "pointer", "other", "alone")}, len("hello") + 1))
        rows, literals = compare(source(2, "hullo", "number"))
        self.assertEqual(rows, {"number": ("content", 75.0), "pointer": ("content", 0.0), "other": exact, "alone": ("missing", 0.0)})
        self.assertEqual(literals, 0)
        self.assertEqual(elf.program(elf.Elf(library))["linker"], [])

    def test_the_place_of_the_data_does_not_matter(self):
        code = function("f", f"{GOT}leal .LC1@GOTOFF(%ebx), %eax\nmovl count@GOTOFF(%ebx), %ecx\n"
                             "movl shared@GOT(%ebx), %edx\ncall outside@PLT")
        original = text(".LC0", "first") + text(".LC1", "hello") + variable("other", 1) + variable("count", 2) \
            + variable("shared", 3, local=False) + code
        ours = variable("shared", 3, local=False) + variable("count", 2) + text(".LC1", "hello") + code
        self.assertEqual(self.compare([original], [ours]), {"f": None})

    def test_wrong_things_are_differences(self):
        def source(string="hello", used="count", called="outside", slot="one", number=5):
            return (text(".LC1", string) + variable("count", 2) + variable("other", 2)
                    + variable("one", 1, local=False) + variable("two", 1, local=False)
                    + function("string", f"{GOT}leal .LC1@GOTOFF(%ebx), %eax")
                    + function("data", f"{GOT}movl {used}@GOTOFF(%ebx), %eax")
                    + function("caller", f"{GOT}call {called}@PLT")
                    + function("got", f"{GOT}movl {slot}@GOT(%ebx), %eax")
                    + function("code", f"movl ${number}, %eax"))
        both = function("plt2", f"{GOT}call inside@PLT")
        self.assertEqual(set(self.compare([source(), both], [source()]).values()), {None, "missing"})
        self.assertEqual(self.compare([source()], [source("help!", "other", "inside", "two", 6)]),
                         {"string": "content", "data": "variable", "caller": "symbol", "got": "slot", "code": "code"})
        self.assertEqual([self.shown[name] for name in ("string", "data", "caller", "got", "code")],
                         ["content: original 'hello', ours 'help!'", "variable: original count, ours other",
                          "symbol: original outside, ours inside", "slot: original one, ours two", "code"])

    def test_a_static_variable_of_c_is_one_of_cpp(self):
        sources = [variable("other", 1) + variable(name, 2) + function("f", f"{GOT}movl {name}@GOTOFF(%ebx), %eax")
                   for name in ("_ZL4mask", "mask", "_ZL5mask")]
        self.assertEqual(self.compare(sources[:1], sources[1:2]), {"f": None})
        self.assertEqual(self.compare(sources[:1], sources[2:]), {"f": "variable"})

    def test_call_inside_one_section(self):
        def source(*order, target="one"):
            bodies = {"one": "one: nop\nret\n.size one, .-one\n", "two": "two: nop\nnop\nret\n.size two, .-two\n",
                      "f": f"f: call {target}\nret\n.size f, .-f\n"}
            return ".text\n" + "".join(f".type {n}, @function\n{bodies[n]}" for n in order)
        original = [source("one", "two", "f")]
        self.assertEqual(self.compare(original, [source("two", "one", "f")])["f"], None)
        self.assertEqual(self.compare(original, [source("one", "two", "f", target="two")])["f"], "call")

    def test_switch_table(self):
        def source(first, second):
            return (function("before", "nop") + function("f", ".La: nop\n.Lb: nop\n" + GOT
                                                         + "movl .Ltable@GOTOFF(%ebx,%ecx,4), %eax")
                    + f".section .rodata\n.Ltable: .long {first}@GOTOFF\n.long {second}@GOTOFF\n")
        self.assertEqual(self.compare([source(".La", ".Lb")], [source(".La", ".Lb")])["f"], None)
        self.assertEqual(self.compare([source(".La", ".Lb")], [source(".Lb", ".La")])["f"], "table")

    def test_static_functions_of_one_name_are_paired(self):
        one, two = (function("same", f"movl ${n}, %eax", local=True) for n in (1, 2))
        library = self.compare([one, two], [two, one])
        self.assertEqual(library, {"same": None})
        rows = elf.compare(elf.Elf(self.folder / "original.so"), [elf.Elf(o) for o in self.objects("ours", one, one)])
        self.assertEqual(sorted(str(r) for s, r in rows if s.name == "same"), ["None", "code"])

    @unittest.skipUnless(shutil.which("ar"), "needs GNU binutils")
    def test_static_library(self):
        paths = [self.folder / "a_file_name_longer_than_sixteen.o", self.folder / "b.o"]
        for path, made in zip(paths, self.objects("x", function("a", "nop"), function("b", "nop"))):
            made.rename(path)
        subprocess.run(["ar", "rc", self.folder / "lib.a", *paths], check=True)
        self.assertEqual([o.path.name for o in elf.objects(self.folder / "lib.a")], [p.name for p in paths])
        self.assertEqual([o.path for o in elf.objects(paths[0])], [paths[0]])


if __name__ == "__main__":
    unittest.main()
