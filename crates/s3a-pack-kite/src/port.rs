//! Canvas component 1 — closed port types and pure connector compatibility.

use std::collections::HashSet;

use crate::KiteError;

/// Closed list of v1 analysis-board port types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PortType {
    Table,
    Transcript,
    AudioSegment,
    CodedExcerpts,
    Result,
    ReportSection,
}

impl PortType {
    /// All v1 port types in canonical order.
    pub const ALL: [PortType; 6] = [
        PortType::Table,
        PortType::Transcript,
        PortType::AudioSegment,
        PortType::CodedExcerpts,
        PortType::Result,
        PortType::ReportSection,
    ];

    /// Stable, exact name of this port type.
    pub fn name(self) -> &'static str {
        match self {
            PortType::Table => "Table",
            PortType::Transcript => "Transcript",
            PortType::AudioSegment => "AudioSegment",
            PortType::CodedExcerpts => "CodedExcerpts",
            PortType::Result => "Result",
            PortType::ReportSection => "ReportSection",
        }
    }

    /// Parse a port type from its exact, case-sensitive `name()`.
    pub fn from_name(input: &str) -> Result<PortType, KiteError> {
        match input {
            "Table" => Ok(PortType::Table),
            "Transcript" => Ok(PortType::Transcript),
            "AudioSegment" => Ok(PortType::AudioSegment),
            "CodedExcerpts" => Ok(PortType::CodedExcerpts),
            "Result" => Ok(PortType::Result),
            "ReportSection" => Ok(PortType::ReportSection),
            _ => Err(KiteError::new(
                "unknown_port_type",
                format!("unknown port type: {input:?}"),
            )),
        }
    }
}

/// Directed subtype declaration: an output of `subtype` may feed an input of `supertype`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SubtypeDecl {
    pub subtype: PortType,
    pub supertype: PortType,
}

/// Validated, acyclic table of directed port subtype declarations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortSubtypes {
    decls: Vec<SubtypeDecl>,
}

impl PortSubtypes {
    /// Validate and construct a subtype table from `decls`, preserving order.
    pub fn from_decls(decls: &[SubtypeDecl]) -> Result<PortSubtypes, KiteError> {
        let mut seen = HashSet::with_capacity(decls.len());
        for &decl in decls {
            if decl.subtype == decl.supertype {
                return Err(KiteError::new(
                    "invalid_subtype",
                    format!(
                        "port type {:?} cannot be declared a subtype of itself",
                        decl.subtype.name()
                    ),
                ));
            }
            if !seen.insert(decl) {
                return Err(KiteError::new(
                    "duplicate_subtype",
                    format!(
                        "duplicate subtype declaration: {:?} -> {:?}",
                        decl.subtype.name(),
                        decl.supertype.name()
                    ),
                ));
            }
        }

        if has_cycle(decls) {
            return Err(KiteError::new(
                "subtype_cycle",
                "subtype declarations form a cycle",
            ));
        }

        Ok(Self {
            decls: decls.to_vec(),
        })
    }

    /// Shipped v1 subtype table (empty).
    pub fn v1() -> PortSubtypes {
        Self { decls: Vec::new() }
    }

    /// Declared subtype pairs in the exact order given to `from_decls`.
    pub fn decls(&self) -> &[SubtypeDecl] {
        &self.decls
    }
}

/// Pure connector rule: `output` may feed `input` iff they are the same type
/// or `output -> input` is directly declared in `subtypes`.
pub fn port_compatible(output: PortType, input: PortType, subtypes: &PortSubtypes) -> bool {
    output == input
        || subtypes
            .decls
            .iter()
            .any(|d| d.subtype == output && d.supertype == input)
}

fn type_index(t: PortType) -> usize {
    match t {
        PortType::Table => 0,
        PortType::Transcript => 1,
        PortType::AudioSegment => 2,
        PortType::CodedExcerpts => 3,
        PortType::Result => 4,
        PortType::ReportSection => 5,
    }
}

fn has_cycle(decls: &[SubtypeDecl]) -> bool {
    const N: usize = PortType::ALL.len();
    // 0 = unvisited, 1 = on current DFS stack, 2 = completely visited
    let mut state = [0u8; N];

    fn dfs(node: usize, decls: &[SubtypeDecl], state: &mut [u8; N]) -> bool {
        state[node] = 1;
        for d in decls {
            if type_index(d.subtype) == node {
                let next = type_index(d.supertype);
                match state[next] {
                    1 => return true,
                    0 => {
                        if dfs(next, decls, state) {
                            return true;
                        }
                    }
                    _ => {}
                }
            }
        }
        state[node] = 2;
        false
    }

    for i in 0..N {
        if state[i] == 0 && dfs(i, decls, &mut state) {
            return true;
        }
    }
    false
}
