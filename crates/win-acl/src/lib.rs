//! DACL planning and handle-bound NTFS operations for the caller's ACL journal.
use std::{collections::BTreeMap, io};

#[cfg(windows)]
mod ntfs;
#[cfg(windows)]
pub use ntfs::*;

pub const READ: u32 = 0x0012_0089;
pub const READ_EXECUTE: u32 = 0x0012_00a9;
pub const WRITE: u32 = 0x0012_019f;
pub const MODIFY: u32 = 0x0013_01bf;
pub const APPEND_CREATE: u32 = 0x0010_0006;
pub const OWNER_RIGHTS_MASK: u32 = 0x0012_0000;
pub const OWNER_RIGHTS: Sid = {
    let mut sid = [0; 68];
    sid[0] = 1; // SID revision
    sid[1] = 1; // One subauthority
    sid[7] = 3; // Creator authority
    sid[8] = 4; // OWNER RIGHTS
    Sid(sid)
};
const DELETE: u32 = 0x0001_0000;
pub const INHERITED: u8 = 0x10;
const CONTAINER_INHERIT: u8 = 0x02;
const DESCENDANTS: u8 = 0x03;
const INHERIT_ONLY: u8 = 0x08;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scope {
    SelfOnly,
    Tree,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Location {
    TargetFile,
    TargetDirectory,
    DescendantFile,
    DescendantDirectory,
}

/// Binary SID with canonical zeroed padding.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Sid([u8; 68]);

impl Sid {
    pub fn from_bytes(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() < 8
            || bytes[0] != 1
            || bytes[1] > 15
            || bytes.len() != 8 + usize::from(bytes[1]) * 4
        {
            return Err(invalid("invalid binary SID"));
        }
        let mut sid = Self([0; 68]);
        sid.0[..bytes.len()].copy_from_slice(bytes);
        Ok(sid)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0[..8 + usize::from(self.0[1]) * 4]
    }
}

impl std::str::FromStr for Sid {
    type Err = io::Error;
    fn from_str(value: &str) -> io::Result<Self> {
        let mut parts = value.split('-');
        let bad_sid = || invalid("invalid SID string");
        if parts.next() != Some("S") || parts.next() != Some("1") {
            return Err(bad_sid());
        }
        let authority: u64 = parts
            .next()
            .ok_or_else(bad_sid)?
            .parse()
            .map_err(|_| bad_sid())?;
        if authority >> 48 != 0 {
            return Err(bad_sid());
        }
        let mut sid = Self([0; 68]);
        sid.0[0] = 1;
        sid.0[2..8].copy_from_slice(&authority.to_be_bytes()[2..]);
        for (index, part) in parts.enumerate() {
            if index >= 15 {
                return Err(bad_sid());
            }
            let rid: u32 = part.parse().map_err(|_| bad_sid())?;
            sid.0[1] += 1;
            sid.0[8 + index * 4..12 + index * 4].copy_from_slice(&rid.to_le_bytes());
        }
        Ok(sid)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Contribution {
    pub sid: Sid,
    pub flags: u8,
    pub mask: u32,
}

pub fn grant_aces(
    scope: Scope,
    location: Location,
    sid: Sid,
    mask: u32,
) -> io::Result<Vec<Contribution>> {
    let file = matches!(location, Location::TargetFile | Location::DescendantFile);
    if sid == OWNER_RIGHTS || mask == 0 || mask & !MODIFY != 0 || (file && mask == APPEND_CREATE) {
        return Err(invalid("invalid trustee or ACL rights mask"));
    }
    if scope == Scope::SelfOnly
        && matches!(
            location,
            Location::DescendantFile | Location::DescendantDirectory
        )
        || scope == Scope::Tree && location == Location::TargetFile
    {
        return Err(invalid("scope does not cover this type of object"));
    }
    let descendants = if mask == APPEND_CREATE {
        CONTAINER_INHERIT
    } else {
        DESCENDANTS
    };
    let ace = |flags, mask| Contribution { sid, flags, mask };
    if scope == Scope::Tree && location == Location::TargetDirectory {
        return Ok(vec![
            ace(0, mask & !DELETE),
            ace(descendants | INHERIT_ONLY, mask),
        ]
        .into_iter()
        .filter(|ace| ace.mask != 0)
        .collect());
    }
    let flags = if location == Location::DescendantDirectory {
        descendants
    } else {
        0
    };
    let mask = if location == Location::TargetDirectory {
        mask & !DELETE
    } else {
        mask
    };
    if mask == 0 {
        return Err(invalid("the target requires a nonzero rights mask"));
    }
    Ok(vec![ace(flags, mask)])
}

pub const fn owner_rights_baseline() -> Contribution {
    Contribution {
        sid: OWNER_RIGHTS,
        flags: DESCENDANTS,
        mask: OWNER_RIGHTS_MASK,
    }
}

fn merged(contributions: &[Contribution]) -> io::Result<Vec<Vec<u8>>> {
    let mut masks = BTreeMap::new();
    for ace in contributions {
        let valid_rights = if ace.sid == OWNER_RIGHTS {
            ace.mask == OWNER_RIGHTS_MASK
        } else {
            ace.mask != 0 && ace.mask & !MODIFY == 0
        };
        if !valid_rights || !matches!(ace.flags, 0 | 2 | 3 | 10 | 11 | 16 | 18 | 19) {
            return Err(invalid("unsupported managed ACE"));
        }
        *masks.entry((ace.sid, ace.flags)).or_insert(0) |= ace.mask;
    }
    Ok(masks
        .into_iter()
        .map(|((sid, flags), mask)| {
            let mut ace = vec![0, flags];
            ace.extend(((8 + sid.as_bytes().len()) as u16).to_le_bytes());
            ace.extend(mask.to_le_bytes());
            ace.extend(sid.as_bytes());
            ace
        })
        .collect())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Dacl {
    revision: u8,
    aces: Vec<Vec<u8>>,
}

impl Dacl {
    pub fn from_bytes(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() < 8 || !matches!(bytes[0], 2 | 4) {
            return Err(invalid("unsupported ACL revision or size"));
        }
        let size = usize::from(u16::from_le_bytes([bytes[2], bytes[3]]));
        let count = usize::from(u16::from_le_bytes([bytes[4], bytes[5]]));
        let mut rest = bytes.get(8..size).ok_or_else(|| invalid("truncated ACL"))?;
        let mut aces = Vec::new();
        let mut previous = 0;
        for _ in 0..count {
            let header = rest.get(..8).ok_or_else(|| invalid("truncated ACE"))?;
            let len = usize::from(u16::from_le_bytes([header[2], header[3]]));
            let ace = rest
                .get(..len)
                .filter(|bytes| bytes.len() >= 16)
                .ok_or_else(|| invalid("invalid ACE size"))?;
            Sid::from_bytes(&ace[8..])?;
            let ordering = order(ace)?;
            if ordering < previous {
                return Err(invalid("noncanonical DACL"));
            }
            previous = ordering;
            aces.push(ace.to_vec());
            rest = &rest[len..];
        }
        Ok(Self {
            revision: bytes[0],
            aces,
        })
    }

    pub fn to_bytes(&self) -> io::Result<Vec<u8>> {
        let size = u16::try_from(8 + self.aces.iter().map(Vec::len).sum::<usize>())
            .map_err(|_| invalid("DACL exceeds NTFS ACL size"))?;
        let count = u16::try_from(self.aces.len()).map_err(|_| invalid("too many ACEs"))?;
        let mut bytes = vec![self.revision, 0];
        bytes.extend(size.to_le_bytes());
        bytes.extend(count.to_le_bytes());
        bytes.extend([0, 0]);
        bytes.extend(self.aces.iter().flatten().copied());
        Ok(bytes)
    }

    pub fn allow_aces(&self) -> impl Iterator<Item = Contribution> + '_ {
        self.aces
            .iter()
            .filter(|ace| ace[0] == 0)
            .map(|ace| Contribution {
                sid: Sid::from_bytes(&ace[8..]).expect("validated ACE"),
                flags: ace[1],
                mask: u32::from_le_bytes(ace[4..8].try_into().expect("validated ACE")),
            })
    }

    /// Derives an original DACL for a newly observed child when the caller has
    /// independently reproduced its inherited ACEs from the parent and ledger.
    /// A duplicate or absent managed ACE makes provenance ambiguous.
    pub fn recompose_without_created_inheritance(
        &self,
        inherited: Contribution,
    ) -> io::Result<Self> {
        if inherited.flags & INHERITED == 0 {
            return Err(invalid("expected a proven inherited ACE"));
        }
        let empty_baseline = Self {
            revision: self.revision,
            aces: Vec::new(),
        };
        self.recompose(&empty_baseline, &[inherited], &[])
    }

    /// Removes the uniquely identifiable management ACEs from the current DACL
    /// and inserts the union of remaining contributions. Duplicates matching
    /// baseline ACEs are disambiguated with baseline counts. An ambiguous edit
    /// is reported as a conflict before any DACL write.
    pub fn recompose(
        &self,
        baseline: &Self,
        previous: &[Contribution],
        next: &[Contribution],
    ) -> io::Result<Self> {
        let mut aces = self.aces.clone();
        for ace in merged(previous)? {
            let baseline_count = baseline.aces.iter().filter(|entry| **entry == ace).count();
            let mut matches = aces.iter().enumerate().filter(|(_, entry)| **entry == ace);
            let index = matches
                .nth(baseline_count)
                .map(|(index, _)| index)
                .filter(|_| matches.next().is_none())
                .ok_or_else(|| conflict("managed ACE missing or ambiguous"))?;
            aces.remove(index);
        }
        for ace in merged(next)? {
            let baseline_count = baseline.aces.iter().filter(|entry| **entry == ace).count();
            if aces.iter().filter(|entry| **entry == ace).count() != baseline_count {
                return Err(conflict("managed ACE overlaps an external edit"));
            }
            let rank = order(&ace)?;
            let pos = aces.partition_point(|other| order(other).expect("validated ACE") <= rank);
            aces.insert(pos, ace);
        }
        Ok(Self {
            revision: self.revision,
            aces,
        })
    }
}

fn order(ace: &[u8]) -> io::Result<u8> {
    match (ace[0], ace[1] & INHERITED != 0) {
        (0 | 1, true) => Ok(2),
        (0, false) => Ok(1),
        (1, false) => Ok(0),
        _ => Err(invalid("unsupported ACE type")),
    }
}

fn conflict(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tree_root_aces_and_t13_surgical_recomposition() {
        let sid = "S-1-5-21-123".parse().unwrap();
        let baseline = Dacl {
            revision: 2,
            aces: merged(&[owner_rights_baseline()]).unwrap(),
        };
        let first = grant_aces(Scope::Tree, Location::TargetDirectory, sid, MODIFY).unwrap();
        assert_eq!(
            first.iter().map(|a| (a.flags, a.mask)).collect::<Vec<_>>(),
            [(0, 0x1201bf), (11, 0x1301bf)]
        );
        let second = grant_aces(Scope::Tree, Location::TargetDirectory, sid, READ).unwrap();
        let mut both = first.clone();
        both.extend(second.clone());
        both.extend(first.clone());
        let current = baseline.recompose(&baseline, &[], &both).unwrap();
        assert_eq!(current.allow_aces().count(), 3);
        let current = current.recompose(&baseline, &both, &second).unwrap();
        assert_eq!(
            current
                .allow_aces()
                .filter(|a| a.sid == sid)
                .collect::<Vec<_>>(),
            second
        );
        assert_eq!(
            current.recompose(&baseline, &second, &[]).unwrap(),
            baseline
        );
    }
}
