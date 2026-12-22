//! Rights and sets of rights, vocabulary version 1.
#[allow(unused_imports)]
use crate::model::ResourceKind;
use vstd::prelude::*;

verus! {

#[derive(Clone, Copy, PartialEq, Eq, Structural)]
pub enum Right { Read, Write }

#[derive(Clone, Copy, PartialEq, Eq, Structural)]
pub struct RightSet { read: bool, write: bool, unrecognised: bool }

impl RightSet {
    pub closed spec fn has(self, right: Right) -> bool {
        match right { Right::Read => self.read, Right::Write => self.write }
    }
    pub closed spec fn has_unrecognised(self) -> bool { self.unrecognised }
}

#[derive(Clone, Copy, PartialEq, Eq, Structural)] pub struct RequestedRights(pub RightSet);
#[derive(Clone, Copy, PartialEq, Eq, Structural)] pub struct RequestedDelegable(pub RightSet);
#[derive(Clone, Copy, PartialEq, Eq, Structural)] pub struct HeldRights(pub RightSet);
#[derive(Clone, Copy, PartialEq, Eq, Structural)] pub struct DelegableRights(pub RightSet);
#[derive(Clone, Copy, PartialEq, Eq, Structural)] pub struct AllowedRights(pub RightSet);
#[derive(Clone, Copy, PartialEq, Eq, Structural)] pub struct WithheldRights(pub RightSet);

/// Vocabulary version 1.
pub open spec fn defined(kind: ResourceKind, right: Right) -> bool {
    match (kind, right) {
        (ResourceKind::FileTree, Right::Read) => true,
        (ResourceKind::FileTree, Right::Write) => true,
        _ => false,
    }
}

pub open spec fn has_unknown(set: RightSet, kind: ResourceKind) -> bool {
    set.has_unrecognised() || exists|right: Right| #[trigger] set.has(right) && !defined(kind, right)
}

impl RightSet {
    pub fn none() -> (set: RightSet)
        ensures !set.has_unrecognised(), forall|right: Right| !set.has(right),
    {
        RightSet { read: false, write: false, unrecognised: false }
    }

    /// Adds this right and no other. Fails to verify if two rights share storage.
    pub fn with(self, right: Right) -> (set: RightSet)
        ensures
            set.has_unrecognised() == self.has_unrecognised(),
            forall|other: Right| #[trigger] set.has(other) <==> self.has(other) || other == right,
    {
        match right {
            Right::Read => RightSet { read: true, ..self },
            Right::Write => RightSet { write: true, ..self },
        }
    }

    /// Records that the source named a right outside the vocabulary.
    pub fn with_unrecognised(self) -> (set: RightSet)
        ensures set.has_unrecognised(), forall|right: Right| #[trigger] set.has(right) <==> self.has(right),
    {
        RightSet { unrecognised: true, ..self }
    }

    pub fn contains(self, right: Right) -> (b: bool)
        ensures b == self.has(right),
    {
        match right { Right::Read => self.read, Right::Write => self.write }
    }

    /// Whether the set names a right that is not defined for this kind. The policy
    /// loader uses this too, so the vocabulary is written once.
    pub fn unknown_for(self, kind: ResourceKind) -> (unknown: bool)
        ensures unknown == has_unknown(self, kind),
    {
        assert(self.has(Right::Read) == self.read && self.has(Right::Write) == self.write);
        match kind {
            ResourceKind::FileTree => self.unrecognised,
            _ => self.unrecognised || self.read || self.write,
        }
    }

    pub(crate) fn is_empty(self) -> (empty: bool)
        ensures empty <==> forall|right: Right| !self.has(right),
    {
        assert(self.has(Right::Read) == self.read && self.has(Right::Write) == self.write);
        !self.read && !self.write
    }

    pub(crate) fn and(self, other: RightSet) -> (set: RightSet)
        ensures
            !set.has_unrecognised(),
            forall|right: Right| #[trigger] set.has(right) <==> self.has(right) && other.has(right),
    {
        RightSet { read: self.read && other.read, write: self.write && other.write, unrecognised: false }
    }

    pub(crate) fn or(self, other: RightSet) -> (set: RightSet)
        ensures
            !set.has_unrecognised(),
            forall|right: Right| #[trigger] set.has(right) <==> self.has(right) || other.has(right),
    {
        RightSet { read: self.read || other.read, write: self.write || other.write, unrecognised: false }
    }

    pub(crate) fn is_within(self, other: RightSet) -> (b: bool)
        ensures b <==> forall|right: Right| #[trigger] self.has(right) ==> other.has(right),
    {
        assert(self.has(Right::Read) == self.read && self.has(Right::Write) == self.write);
        assert(other.has(Right::Read) == other.read && other.has(Right::Write) == other.write);
        (!self.read || other.read) && (!self.write || other.write)
    }

    pub(crate) fn except(self, other: RightSet) -> (set: RightSet)
        ensures
            !set.has_unrecognised(),
            forall|right: Right| #[trigger] set.has(right) <==> self.has(right) && !other.has(right),
    {
        RightSet { read: self.read && !other.read, write: self.write && !other.write, unrecognised: false }
    }
}

/// Storage distinguishes every set of rights.
pub(crate) proof fn same_rights_same_set(a: RightSet, b: RightSet)
    requires
        a.has_unrecognised() == b.has_unrecognised(),
        forall|right: Right| #[trigger] a.has(right) <==> b.has(right),
    ensures a == b,
{
    assert(a.has(Right::Read) == b.has(Right::Read) && a.has(Right::Write) == b.has(Right::Write));
}

} // verus!
