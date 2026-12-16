//! Canvas component 2 — in-memory graph document (kinds, nodes, links).

use std::collections::{BTreeMap, HashSet};

use crate::{KiteError, PortType};

/// Direction of a declared port on a node kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PortDirection {
    Input,
    Output,
}

/// Cardinality of a declared port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PortArity {
    Single,
    Multiple,
}

/// Whether a port is required or optional on a node kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PortPresence {
    Required,
    Optional,
}

/// Declaration of a single port on a `NodeKind`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortDecl {
    pub name: String,
    pub direction: PortDirection,
    pub port_type: PortType,
    pub arity: PortArity,
    pub presence: PortPresence,
}

/// Definition of a node kind and its ordered port declarations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeKind {
    id: String,
    version: u32,
    ports: Vec<PortDecl>,
}

impl NodeKind {
    /// Validate and construct a `NodeKind` with unique, non-empty port names.
    pub fn new(
        id: impl Into<String>,
        version: u32,
        ports: Vec<PortDecl>,
    ) -> Result<NodeKind, KiteError> {
        let id = id.into();
        if id.is_empty() {
            return Err(KiteError::new(
                "invalid_kind_id",
                "node kind id must not be empty",
            ));
        }

        let mut seen_ports = HashSet::with_capacity(ports.len());
        for p in &ports {
            if p.name.is_empty() {
                return Err(KiteError::new(
                    "invalid_port_name",
                    "port name must not be empty",
                ));
            }
            if !seen_ports.insert(p.name.as_str()) {
                return Err(KiteError::new(
                    "duplicate_port",
                    format!("duplicate port name: {:?}", p.name),
                ));
            }
        }

        Ok(Self { id, version, ports })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn ports(&self) -> &[PortDecl] {
        &self.ports
    }

    pub fn port(&self, name: &str) -> Option<&PortDecl> {
        self.ports.iter().find(|p| p.name == name)
    }
}

/// Registry of `NodeKind`s keyed by unique kind id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KindRegistry {
    kinds: Vec<NodeKind>,
}

impl KindRegistry {
    /// Build a `KindRegistry`, rejecting duplicate kind ids (even across versions).
    pub fn from_kinds(kinds: Vec<NodeKind>) -> Result<KindRegistry, KiteError> {
        let mut seen = HashSet::with_capacity(kinds.len());
        for k in &kinds {
            if !seen.insert(k.id()) {
                return Err(KiteError::new(
                    "duplicate_kind",
                    format!("duplicate node kind: {:?}", k.id()),
                ));
            }
        }
        Ok(Self { kinds })
    }

    pub fn kinds(&self) -> &[NodeKind] {
        &self.kinds
    }

    pub fn kind(&self, id: &str) -> Option<&NodeKind> {
        self.kinds.iter().find(|k| k.id() == id)
    }

    pub fn ports_for_kind(&self, id: &str) -> Result<&[PortDecl], KiteError> {
        self.kind(id)
            .map(NodeKind::ports)
            .ok_or_else(|| KiteError::new("unknown_kind", format!("unknown node kind: {id:?}")))
    }
}

/// Caller-chosen non-empty identifier for a node in a `Graph`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId(String);

impl NodeId {
    pub fn new(id: impl Into<String>) -> Result<NodeId, KiteError> {
        let id = id.into();
        if id.is_empty() {
            return Err(KiteError::new(
                "invalid_node_id",
                "node id must not be empty",
            ));
        }
        Ok(Self(id))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Finite 2D graph-space coordinates.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Position {
    x: f64,
    y: f64,
}

impl Position {
    pub fn new(x: f64, y: f64) -> Result<Position, KiteError> {
        if !x.is_finite() || !y.is_finite() {
            return Err(KiteError::new(
                "invalid_position",
                format!("position coordinates must be finite: ({x}, {y})"),
            ));
        }
        Ok(Self { x, y })
    }

    pub fn x(&self) -> f64 {
        self.x
    }

    pub fn y(&self) -> f64 {
        self.y
    }
}

/// Node instance stored in a `Graph`.
#[derive(Debug, Clone, PartialEq)]
pub struct GraphNode {
    id: NodeId,
    kind: String,
    kind_version: u32,
    params: BTreeMap<String, String>,
    position: Position,
}

impl GraphNode {
    pub fn new(
        id: NodeId,
        kind: impl Into<String>,
        kind_version: u32,
        params: BTreeMap<String, String>,
        position: Position,
    ) -> GraphNode {
        Self {
            id,
            kind: kind.into(),
            kind_version,
            params,
            position,
        }
    }

    pub fn id(&self) -> &NodeId {
        &self.id
    }

    pub fn kind(&self) -> &str {
        &self.kind
    }

    pub fn kind_version(&self) -> u32 {
        self.kind_version
    }

    pub fn params(&self) -> &BTreeMap<String, String> {
        &self.params
    }

    pub fn position(&self) -> Position {
        self.position
    }
}

/// Opaque graph-assigned identifier for a `Link` (never reused).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LinkId(u64);

/// Directed link from an output port to an input port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    id: LinkId,
    from_node: NodeId,
    from_port: String,
    to_node: NodeId,
    to_port: String,
}

impl Link {
    pub fn id(&self) -> LinkId {
        self.id
    }

    pub fn from_node(&self) -> &NodeId {
        &self.from_node
    }

    pub fn from_port(&self) -> &str {
        &self.from_port
    }

    pub fn to_node(&self) -> &NodeId {
        &self.to_node
    }

    pub fn to_port(&self) -> &str {
        &self.to_port
    }
}

/// In-memory analysis-board graph document.
#[derive(Debug, Clone, PartialEq)]
pub struct Graph {
    registry: KindRegistry,
    nodes: Vec<GraphNode>,
    links: Vec<Link>,
    next_link_id: u64,
}

impl Graph {
    pub fn new(registry: KindRegistry) -> Graph {
        Self {
            registry,
            nodes: Vec::new(),
            links: Vec::new(),
            next_link_id: 1,
        }
    }

    pub fn registry(&self) -> &KindRegistry {
        &self.registry
    }

    pub fn add_node(&mut self, node: GraphNode) -> Result<(), KiteError> {
        if self.nodes.iter().any(|n| n.id() == node.id()) {
            return Err(KiteError::new(
                "duplicate_node",
                format!("duplicate node id: {:?}", node.id().as_str()),
            ));
        }

        let kind = self.registry.kind(node.kind()).ok_or_else(|| {
            KiteError::new(
                "unknown_kind",
                format!("unknown node kind: {:?}", node.kind()),
            )
        })?;

        if node.kind_version() != kind.version() {
            return Err(KiteError::new(
                "kind_version_mismatch",
                format!(
                    "kind {:?} version mismatch: expected {}, got {}",
                    node.kind(),
                    kind.version(),
                    node.kind_version()
                ),
            ));
        }

        self.nodes.push(node);
        Ok(())
    }

    pub fn remove_node(&mut self, id: &NodeId) -> Result<GraphNode, KiteError> {
        let Some(pos) = self.nodes.iter().position(|n| n.id() == id) else {
            return Err(KiteError::new(
                "unknown_node",
                format!("unknown node id: {:?}", id.as_str()),
            ));
        };
        let removed = self.nodes.remove(pos);
        self.links
            .retain(|l| l.from_node() != id && l.to_node() != id);
        Ok(removed)
    }

    pub fn node(&self, id: &NodeId) -> Option<&GraphNode> {
        self.nodes.iter().find(|n| n.id() == id)
    }

    pub fn nodes(&self) -> &[GraphNode] {
        &self.nodes
    }

    pub fn add_link(
        &mut self,
        from: &NodeId,
        from_port: &str,
        to: &NodeId,
        to_port: &str,
    ) -> Result<LinkId, KiteError> {
        let from_node = self.node(from).ok_or_else(|| {
            KiteError::new(
                "unknown_node",
                format!("unknown node id: {:?}", from.as_str()),
            )
        })?;
        let to_node = self.node(to).ok_or_else(|| {
            KiteError::new(
                "unknown_node",
                format!("unknown node id: {:?}", to.as_str()),
            )
        })?;

        let from_kind = self.registry.kind(from_node.kind()).ok_or_else(|| {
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

        let to_kind = self.registry.kind(to_node.kind()).ok_or_else(|| {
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

        let id = LinkId(self.next_link_id);
        self.next_link_id += 1;
        self.links.push(Link {
            id,
            from_node: from.clone(),
            from_port: from_port.to_string(),
            to_node: to.clone(),
            to_port: to_port.to_string(),
        });
        Ok(id)
    }

    pub fn remove_link(&mut self, id: LinkId) -> Result<Link, KiteError> {
        let Some(pos) = self.links.iter().position(|l| l.id() == id) else {
            return Err(KiteError::new("unknown_link", "unknown link id"));
        };
        Ok(self.links.remove(pos))
    }

    pub fn link(&self, id: LinkId) -> Option<&Link> {
        self.links.iter().find(|l| l.id() == id)
    }

    pub fn links(&self) -> &[Link] {
        &self.links
    }

    pub fn incoming(&self, id: &NodeId) -> Result<Vec<&Link>, KiteError> {
        if self.node(id).is_none() {
            return Err(KiteError::new(
                "unknown_node",
                format!("unknown node id: {:?}", id.as_str()),
            ));
        }
        Ok(self.links.iter().filter(|l| l.to_node() == id).collect())
    }

    pub fn outgoing(&self, id: &NodeId) -> Result<Vec<&Link>, KiteError> {
        if self.node(id).is_none() {
            return Err(KiteError::new(
                "unknown_node",
                format!("unknown node id: {:?}", id.as_str()),
            ));
        }
        Ok(self.links.iter().filter(|l| l.from_node() == id).collect())
    }
}
