"""Minimal persistent domain model used by the audit drill."""
from persistent import Persistent
from BTrees.OOBTree import OOBTree


class LedgerEntry(Persistent):
    def __init__(self, seq, note, amount):
        self.seq = seq
        self.note = note
        self.amount = amount

    def as_dict(self):
        return {"seq": self.seq, "note": self.note, "amount": self.amount}


class Ledger(Persistent):
    def __init__(self):
        self.entries = OOBTree()
        self.counter = 0
        self.title = "archive-ledger"

    def add(self, note, amount):
        self.counter += 1
        self.entries[self.counter] = LedgerEntry(self.counter, note, amount)
        return self.counter
