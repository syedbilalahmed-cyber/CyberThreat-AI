"""Schemas for Normalized Threat Relationship Graph & Security Topology."""
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field


NodeType = Literal[
    "target",
    "domain",
    "ipv4",
    "ipv6",
    "asn",
    "organization",
    "network",
    "location",
    "nameserver",
    "mailserver",
    "cname",
    "ptr",
    "certificate",
    "http_endpoint",
    "file",
    "hash",
    "virustotal",
]

SourceAttribution = Literal[
    "Target Input",
    "RDAP",
    "DNS",
    "IP Intelligence",
    "VirusTotal",
    "TLS",
    "HTTP",
    "File Analysis",
    "Hash Intelligence",
]


class TopologyNode(BaseModel):
    """Normalized security graph node."""

    id: str = Field(..., description="Unique node identifier")
    type: NodeType = Field(..., description="Semantic entity type")
    label: str = Field(..., description="Human-readable node label")
    sublabel: Optional[str] = Field(default=None, description="Descriptive subtitle or category")
    source: SourceAttribution = Field(..., description="Authoritative data collector source")
    category: str = Field(..., description="High-level category grouping")
    details: Optional[Dict[str, Any]] = Field(default=None, description="Actual verified attributes")


class TopologyEdge(BaseModel):
    """Normalized security graph directed edge."""

    id: str = Field(..., description="Unique edge identifier")
    source: str = Field(..., description="Source node ID")
    target: str = Field(..., description="Target node ID")
    label: str = Field(..., description="Relationship semantic description")
    source_type: SourceAttribution = Field(..., description="Data collector validating this relationship")


class TopologySummary(BaseModel):
    """Summary metrics of the topology graph."""

    total_nodes: int
    total_edges: int
    sources: List[SourceAttribution]


class TopologyGraphResponse(BaseModel):
    """Normalized security topology response."""

    target: str
    target_type: str
    scanned_at: str
    nodes: List[TopologyNode]
    edges: List[TopologyEdge]
    summary: TopologySummary
