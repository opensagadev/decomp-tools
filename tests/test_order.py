import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

# the command imports the game's modules; what is tested here needs none of them
with patch.dict(sys.modules, match=SimpleNamespace(), reloccheck=SimpleNamespace()):
    from annotated import order
sys.modules.pop("annotated.order", None)


def calls(**functions):
    """{name: {callee: None}} from name="callee callee"."""
    return {name: dict.fromkeys(callees.split()) for name, callees in functions.items()}


def unit(written, addresses, late=(), **functions):
    """A Unit of one file x.cpp; `addresses` names the functions in the order the original has them."""
    names = [*written.split(), *late]
    return order.Unit(emitted=names, written=written.split(), late=list(late),
                      calls=calls(**{name: functions.get(name, "") for name in names}),
                      addresses={name: 0x1000 + 0x10 * index for index, name in enumerate(addresses.split())},
                      places={name: (Path("x.cpp"), line) for line, name in enumerate(written.split(), 1)}, names={})


class RuleTests(unittest.TestCase):
    def test_a_function_waits_for_what_is_written_below_it_and_comes_in_rounds(self):
        found = order.simulate("b1 b2 b3 b4 z".split(), [], calls(b1="b4", b2="b3", b3="z", b4="b2", z=""))
        self.assertEqual(found, ["z", "b3", "b2", "b4", "b1"])

    def test_the_last_written_of_a_circle_is_emitted_at_once(self):
        found = order.simulate("r1 m r2 caller".split(), [], calls(r1="r2", m="", r2="r1", caller="r1"))
        self.assertEqual(found, ["m", "r2", "r1", "caller"])

    def test_templates_are_born_behind_the_written_functions(self):
        found = order.simulate("user m z".split(), ["twice"], calls(user="twice", m="", z="", twice=""))
        self.assertEqual(found, ["m", "z", "twice", "user"])


class MoveTests(unittest.TestCase):
    def test_a_caller_written_below_what_it_waits_for_is_moved_above(self):
        # the original has a in round 1, so it was written above the z it calls
        found = order.plan(unit("z a b", "z b a", a="z"))
        self.assertEqual((found.before, found.after, found.left), (1, 0, []))
        self.assertEqual(order.simulate(found.order, [], calls(z="", a="z", b="")), ["z", "b", "a"])

    def test_what_no_move_repairs_is_left_with_its_reason(self):
        one = unit("a", "t a", late=["t"])
        found = order.plan(one)
        self.assertEqual((found.after, found.moves, found.left), (1, {}, ["a"]))
        self.assertEqual(order.reason(one, "t"), "template or compiler-made")
        self.assertIn("calls nothing of this unit", order.reason(one, "a"))
        two = unit("a b", "a b", a="b")
        self.assertEqual(order.reason(two, "a"), "calls what comes after it: 1010 b")


class RoundTests(unittest.TestCase):
    def test_a_waiting_function_is_placed_above_what_it_calls_in_the_round_before(self):
        one = unit("x a b", "x a b", a="x", b="a")
        found = order.round_report(one, [0x1010, 0x1020])
        self.assertEqual(found[0], "---- round 1")
        self.assertTrue(found[1].startswith("1010 ") and found[1].endswith("write BEFORE 1000"))
        self.assertTrue(found[-1].endswith("write BEFORE 1010"))

    def test_a_leaf_in_a_late_round_cannot_be_there(self):
        found = order.round_report(unit("x a", "x a"), [0x1010])
        self.assertIn("PROBLEM: calls nothing of round 0 (no calls)", found[-1])


if __name__ == "__main__":
    unittest.main()
