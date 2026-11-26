"""Property decomposition and cone-of-influence (COI) slicing.

A universally quantified invariant such as
``forall u, r: knows[u, r] => intended_read[u, r]`` is split into one
*obligation* per binding. For each obligation we compute the set of slots that
can influence it (its cone of influence): the slots it reads, plus — for every
action that writes one of those slots — the slots read by that action's guard
and by the right-hand sides of the relevant assignments, until a fixed point.

Actions that write nothing in the cone are irrelevant: they cannot change any
slot the obligation depends on. Exploring the *projection* of the system on the
cone is therefore exact for that obligation, and usually exponentially smaller
than the whole state space. Obligations whose cones are contained in another
cone are checked together in the larger slice.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..model.grounding import GroundModel, slots_of


@dataclass
class Slice:
    id: int
    slots: list[int]  # global slot ids, sorted
    actions: list[int]  # ground action ids
    obligations: list[int]
    slot_map: dict[int, int] = field(default_factory=dict)  # global slot -> position
    keep: frozenset[int] = field(default_factory=frozenset)

    def project(self, state: tuple[int, ...]) -> tuple[int, ...]:
        return tuple(state[s] for s in self.slots)


class ConeIndex:
    """Precomputed writer tables used to compute cones quickly."""

    def __init__(self, gm: GroundModel) -> None:
        self.gm = gm
        self.writers: dict[int, list[int]] = {}
        # (action, slot) -> slots read to compute that slot's next value
        self.update_reads: dict[tuple[int, int], set[int]] = {}
        for a in gm.actions:
            for u in a.updates:
                self.writers.setdefault(u.slot, []).append(a.id)
                reads = self.update_reads.setdefault((a.id, u.slot), set())
                reads |= slots_of(u.value)
                if u.cond is not None:
                    reads |= slots_of(u.cond)

    def cone(self, seed: frozenset[int]) -> frozenset[int]:
        cone = set(seed)
        work = list(seed)
        while work:
            slot = work.pop()
            for aid in self.writers.get(slot, ()):
                a = self.gm.actions[aid]
                for s in a.guard_reads | self.update_reads[(aid, slot)]:
                    if s not in cone:
                        cone.add(s)
                        work.append(s)
        return frozenset(cone)


def build_slices(gm: GroundModel, *, enabled: bool = True) -> list[Slice]:
    """Group obligations into slices (one slice with everything if disabled)."""
    all_slots = list(range(len(gm.layout.slots)))
    if not enabled or not gm.obligations:
        sl = Slice(0, all_slots, [a.id for a in gm.actions], [o.id for o in gm.obligations])
        sl.slot_map = {s: i for i, s in enumerate(sl.slots)}
        sl.keep = frozenset(all_slots)
        return [sl]
    index = ConeIndex(gm)
    cones = [(index.cone(o.reads), o.id) for o in gm.obligations]
    cones.sort(key=lambda c: -len(c[0]))  # big cones first so small ones can join them
    groups: list[tuple[frozenset[int], list[int]]] = []
    for cone, oid in cones:
        for g_cone, members in groups:
            if cone <= g_cone:
                members.append(oid)
                break
        else:
            groups.append((cone, [oid]))
    slices = []
    for i, (cone, members) in enumerate(groups):
        acts = sorted({aid for s in cone for aid in index.writers.get(s, ())})
        sl = Slice(i, sorted(cone), acts, sorted(members))
        sl.slot_map = {s: p for p, s in enumerate(sl.slots)}
        sl.keep = cone
        slices.append(sl)
    return slices
