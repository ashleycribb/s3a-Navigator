//! Canvas component 3 — pure wire connection policy (`check_connect`).

use std::collections::HashSet;

use crate::{port_compatible, Graph, KiteError, NodeId, PortArity, PortDirection, PortSubtypes};

/// Pure connection policy check: returns `Ok(())` iff a wire from
/// `(from, from_port)` to `(to, to_port)` may be added under `subtypes`.
///
/// Checks run in order and the first failure is returned:
/// 1. Structural (`unknown_node`, `unknown_port`, `wrong_port_direction`)
/// 2. `self_loop`
/// 3. `type_mismatch`
/// 4. `duplicate_link`
/// 5. `port_taken`
/// 6. `cycle`
pub fn check_connect(
    graph: &Graph,
    from: &NodeId,
    from_port: &str,
    to: &NodeId,
    to_port: &str,
    subtypes: &PortSubtypes,
) -> Result<(), KiteError> {
    let from_node = graph.node(from).ok_or_else(|| {
        KiteError::new(
            "unknown_node",
            format!("unknown node id: {:?}", from.as_str()),
        )
    })?;
    let to_node = graph.node(to).ok_or_else(|| {
        KiteError::new(
            "unknown_node",
            format!("unknown node id: {:?}", to.as_str()),
        )
    })?;

    let from_kind = graph.registry().kind(from_node.kind()).ok_or_else(|| {
        KiteError::new(
            "unknown_kind",
            format!("unknown node kind: {:?}", from_node.kind()),
        )
    })?;
    let from_decl = from_kind.port(from_port).ok_or_else(|| {
        KiteError::new(
            "unknown_port",
            format!("unknown port {from_port:?} on kind {:?}", from_kind.id()),
        )
    })?;
    if from_decl.direction != PortDirection::Output {
        return Err(KiteError::new(
            "wrong_port_direction",
            format!(
                "port {from_port:?} on kind {:?} is not an output",
                from_kind.id()
            ),
        ));
    }

    let to_kind = graph.registry().kind(to_node.kind()).ok_or_else(|| {
        KiteError::new(
            "unknown_kind",
            format!("unknown node kind: {:?}", to_node.kind()),
        )
    })?;
    let to_decl = to_kind.port(to_port).ok_or_else(|| {
        KiteError::new(
            "unknown_port",
            format!("unknown port {to_port:?} on kind {:?}", to_kind.id()),
        )
    })?;
    if to_decl.direction != PortDirection::Input {
        return Err(KiteError::new(
            "wrong_port_direction",
            format!(
                "port {to_port:?} on kind {:?} is not an input",
                to_kind.id()
            ),
        ));
    }

    if from == to {
        return Err(KiteError::new(
            "self_loop",
            format!("self-loop on node {:?}", from.as_str()),
        ));
    }

    if !port_compatible(from_decl.port_type, to_decl.port_type, subtypes) {
        return Err(KiteError::new(
            "type_mismatch",
            format!(
                "incompatible port types: {} -> {}",
                from_decl.port_type.name(),
                to_decl.port_type.name()
            ),
        ));
    }

    if graph.links().iter().any(|l| {
        l.from_node() == from
            && l.from_port() == from_port
            && l.to_node() == to
            && l.to_port() == to_port
    }) {
        return Err(KiteError::new(
            "duplicate_link",
            format!("duplicate link to port {to_port:?}"),
        ));
    }

    if to_decl.arity == PortArity::Single
        && graph
            .links()
            .iter()
            .any(|l| l.to_node() == to && l.to_port() == to_port)
    {
        return Err(KiteError::new(
            "port_taken",
            format!(
                "single input port {to_port:?} on node {:?} is already occupied",
                to.as_str()
            ),
        ));
    }

    if reaches(graph, to, from) {
        return Err(KiteError::new(
            "cycle",
            format!(
                "connecting {:?} -> {:?} would close a cycle",
                from.as_str(),
                to.as_str()
            ),
        ));
    }

    Ok(())
}

fn reaches(graph: &Graph, start: &NodeId, target: &NodeId) -> bool {
    let mut visited = HashSet::new();
    let mut stack = vec![start];
    while let Some(cur) = stack.pop() {
        if cur == target {
            return true;
        }
        if !visited.insert(cur) {
            continue;
        }
        if let Ok(outgoing) = graph.outgoing(cur) {
            for link in outgoing {
                stack.push(link.to_node());
            }
        }
    }
    false
}
