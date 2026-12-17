"""The infrastructure diagram, as Mermaid (shows on GitHub) and draw.io (editable).

Both come from one model built from the scan: groups (regions, VPCs), nodes (entry points,
compute, data stores, messaging) and the links that configuration reveals:

- Route 53 alias and CNAME records to CloudFront, load balancers and API Gateway;
- CloudFront to its origins;
- load balancers to the servers, containers and functions behind them.

Traffic between an application and its database is not in any configuration AWS exposes, so
the diagram places data stores in their network but does not guess those links.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from xml.sax.saxutils import escape, quoteattr

from .collectors import GLOBAL
from .scan import ScanResult

MAX_PER_KIND = 12  # per group; the rest collapse into one "+N more" node
RISK_SEVERITIES = {"critical", "high", "medium"}


@dataclass
class Node:
    id: str
    label: str
    shape: str  # entry, compute, data, queue, external
    kind: str = ""  # what it is (lb, ec2, rds...), for capping per kind
    risk: bool = False


@dataclass
class Group:
    id: str
    label: str
    kind: str  # edge, region, vpc, external
    nodes: list[Node] = field(default_factory=list)
    groups: list[Group] = field(default_factory=list)

    def empty(self) -> bool:
        return not self.nodes and all(g.empty() for g in self.groups)


@dataclass
class Diagram:
    groups: list[Group]
    edges: list[tuple[str, str, str]]

    def nodes(self) -> list[Node]:
        out: list[Node] = []

        def walk(group: Group) -> None:
            out.extend(group.nodes)
            for child in group.groups:
                walk(child)

        for g in self.groups:
            walk(g)
        return out


def _norm(dns: str) -> str:
    dns = dns.strip().lower().rstrip(".")
    return dns[len("dualstack.") :] if dns.startswith("dualstack.") else dns


S3_HOST = re.compile(r"^(?P<bucket>.+?)\.s3([.-][a-z0-9-]+)*\.amazonaws\.com$")


class _Builder:
    def __init__(self, result: ScanResult):
        from .report import split_idle_regions  # avoids an import cycle

        self.resources, _ = split_idle_regions(result)
        self.result = result
        self.count = 0
        self.dns: dict[str, str] = {}  # DNS name -> node id
        self.node_of: dict[str, str] = {}  # resource id -> node id
        self.ref_nodes: dict[str, set[str]] = defaultdict(set)  # "service:name" -> node ids
        self.edges: dict[tuple[str, str], list[str]] = {}

    def _id(self, prefix: str) -> str:
        self.count += 1
        return f"{prefix}{self.count}"

    def _add(self, group: Group, shape: str, label: str, kind: str) -> Node:
        node = Node(self._id("n"), label, shape, kind)
        group.nodes.append(node)
        return node

    def _link(self, src: str | None, dst: str | None, label: str = "") -> None:
        if not src or not dst or src == dst:
            return
        labels = self.edges.setdefault((src, dst), [])
        if label and label not in labels:
            labels.append(label)

    # ---- nodes ----------------------------------------------------------------------------

    def build(self) -> Diagram:
        by = defaultdict(list)
        for r in self.resources:
            by[(r.service, r.type)].append(r)
        subnet_vpc = {r.id: r.details.get("vpc") for r in by[("vpc", "subnet")]}

        edge = Group(self._id("g"), "DNS and CDN", "edge")
        for z in by[("route53", "hosted-zone")]:
            if z.details.get("private"):
                continue
            node = self._add(edge, "entry", f"{z.name} (DNS zone)", "zone")
            self.node_of[z.id] = node.id
            self.ref_nodes[f"route53:{z.name}"].add(node.id)
        for d in by[("cloudfront", "distribution")]:
            alias = (d.details.get("aliases") or "").split(",")[0]
            node = self._add(edge, "entry", f"CloudFront {alias or d.name}", "cloudfront")
            self.node_of[d.id] = node.id
            self.dns[_norm(d.name)] = node.id

        regions: dict[str, Group] = {}
        vpcs: dict[str, Group] = {}
        for v in by[("vpc", "vpc")]:
            region = self._region(regions, v.region)
            label = f"VPC {v.name or ('default' if v.details.get('default') else v.id)}"
            vpcs[v.id] = Group(self._id("g"), f"{label} ({v.details.get('cidr')})", "vpc")
            region.groups.append(vpcs[v.id])

        def home(r, vpc_id=None):
            vpc_id = vpc_id or r.details.get("vpc")
            return vpcs.get(vpc_id) or self._region(regions, r.region)

        for lb in by[("elb", "load-balancer")] + by[("elb", "classic-load-balancer")]:
            kind = (lb.details.get("type") or "classic").upper()
            kind = {"APPLICATION": "ALB", "NETWORK": "NLB", "GATEWAY": "GWLB"}.get(kind, kind)
            scheme = lb.details.get("scheme") or ""
            label = f"{kind} {lb.name}" + (" (internal)" if scheme == "internal" else "")
            node = self._add(home(lb), "entry", label, "lb")
            self.node_of[lb.id] = node.id
            self.node_of[lb.name] = node.id
            if lb.details.get("dns"):
                self.dns[_norm(lb.details["dns"])] = node.id

        for api in by[("apigateway", "rest-api")] + by[("apigateway", "http-api")]:
            node = self._add(self._region(regions, api.region), "entry", f"API {api.name}", "api")
            dns = api.details.get("dns") or (api.details.get("endpoint") or "").split("//")[-1]
            if dns:
                self.dns[_norm(dns)] = node.id

        # Servers: one node per Auto Scaling group or Name tag, so 40 copies are one box.
        groups = defaultdict(list)
        for i in by[("ec2", "instance")]:
            if i.details.get("state") in ("terminated", "shutting-down"):
                continue
            key = i.details.get("asg") or i.name or i.id
            groups[(i.region, i.details.get("vpc"), key)].append(i)
        for (_region, _vpc, key), members in sorted(groups.items()):
            types = sorted({m.details.get("type") or "?" for m in members})
            label = f"EC2 {key}" + (f" x{len(members)}" if len(members) > 1 else "")
            label += f" ({', '.join(types)})"
            node = self._add(home(members[0]), "compute", label, "ec2")
            for m in members:
                self.node_of[m.id] = node.id
                for sg in m.details.get("security_groups") or []:
                    self.ref_nodes[f"sg:{sg}"].add(node.id)

        for svc in by[("ecs", "service")]:
            subnets = svc.details.get("subnets") or []
            vpc_id = subnet_vpc.get(subnets[0]) if subnets else None
            label = f"ECS {svc.name} ({svc.details.get('running')} running)"
            node = self._add(home(svc, vpc_id), "compute", label, "ecs")
            for tg in svc.details.get("target_groups") or []:
                self.node_of.setdefault(f"ecs-tg:{tg}", node.id)
        for c in by[("eks", "cluster")]:
            label = f"EKS {c.name} ({c.details.get('version')})"
            self.node_of[c.id] = self._add(home(c), "compute", label, "eks").id
        for f in by[("lambda", "function")]:
            node = self._add(home(f), "compute", f"Lambda {f.name}", "lambda")
            self.node_of[f.id] = node.id

        for d in by[("rds", "db-instance")]:
            node = self._add(home(d), "data", f"RDS {d.name} ({d.details.get('engine')})", "rds")
            self.ref_nodes[f"rds:{d.name}"].add(node.id)
        data_kinds = [
            (("dynamodb", "table"), "DynamoDB", "dynamodb"),
            (("elasticache", "cache-cluster"), "ElastiCache", "elasticache"),
            (("s3", "bucket"), "S3", "s3"),
        ]
        for key, prefix, kind in data_kinds:
            for r in by[key]:
                node = self._add(
                    self._region(regions, r.region), "data", f"{prefix} {r.name}", kind
                )
                self.ref_nodes[f"{kind}:{r.name}"].add(node.id)
                if kind == "s3":
                    self.node_of[f"bucket:{r.name}"] = node.id
        queue_kinds = [
            (("sqs", "queue"), "SQS", "sqs"),
            (("sns", "topic"), "SNS", "sns"),
            (("msk", "cluster"), "MSK", "msk"),
        ]
        for key, prefix, kind in queue_kinds:
            for r in by[key]:
                self._add(self._region(regions, r.region), "queue", f"{prefix} {r.name}", kind)

        # ---- links ----------------------------------------------------------------------------
        external = Group(self._id("g"), "Outside this account", "external")
        outside: dict[str, str] = {}

        def target_of(dns: str) -> str | None:
            dns = _norm(dns)
            if dns in self.dns:
                return self.dns[dns]
            match = S3_HOST.match(dns)
            if match and f"bucket:{match['bucket']}" in self.node_of:
                return self.node_of[f"bucket:{match['bucket']}"]
            return None

        for z in by[("route53", "hosted-zone")]:
            src = self.node_of.get(z.id)
            for name, target in z.details.get("pointers") or []:
                self._link(src, target_of(target), name)
        for d in by[("cloudfront", "distribution")]:
            for origin in filter(None, (d.details.get("origins") or "").split(",")):
                dst = target_of(origin)
                if dst is None:
                    if origin not in outside:
                        outside[origin] = self._add(external, "external", origin, "external").id
                    dst = outside[origin]
                self._link(self.node_of.get(d.id), dst, "origin")
        for tg in by[("elb", "target-group")]:
            for lb_arn in tg.details.get("load_balancers") or []:
                src = self.node_of.get(lb_arn)
                behind = [self.node_of.get(t) for t in tg.details.get("targets") or []]
                behind.append(self.node_of.get(f"ecs-tg:{tg.id}"))
                for dst in filter(None, behind):
                    self._link(src, dst)
        for lb in by[("elb", "classic-load-balancer")]:
            for target in lb.details.get("targets") or []:
                self._link(self.node_of.get(lb.id), self.node_of.get(target))

        # ---- risk marks -------------------------------------------------------------------------
        risky = {
            node_id
            for f in self.result.findings
            if f.severity in RISK_SEVERITIES and f.ref
            for node_id in self.ref_nodes.get(f.ref, ())
        }
        for node in self._all_nodes(edge, regions):
            node.risk = node.id in risky

        top = [edge] + [regions[r] for r in sorted(regions)] + [external]
        for g in top:
            self._cap(g)
        edges = [
            (s, d, ", ".join(labels[:2]) + (f" +{len(labels) - 2}" if len(labels) > 2 else ""))
            for (s, d), labels in self.edges.items()
        ]
        kept = {n.id for g in top for n in _walk(g)}
        return Diagram(
            [g for g in top if not g.empty()],
            [e for e in edges if e[0] in kept and e[1] in kept],
        )

    def _region(self, regions: dict[str, Group], region: str) -> Group:
        if region == GLOBAL:
            region = "us-east-1"
        if region not in regions:
            regions[region] = Group(self._id("g"), f"Region {region}", "region")
        return regions[region]

    def _all_nodes(self, edge: Group, regions: dict[str, Group]) -> list[Node]:
        return [n for g in [edge, *regions.values()] for n in _walk(g)]

    def _cap(self, group: Group) -> None:
        """Keep at most MAX_PER_KIND nodes of a kind per group, preferring linked or risky ones."""
        linked = {n for pair in self.edges for n in pair}
        by_kind = defaultdict(list)
        for n in group.nodes:
            by_kind[n.kind].append(n)
        kept = []
        for kind, nodes in by_kind.items():
            nodes.sort(key=lambda n: (not n.risk, n.id not in linked))
            kept += nodes[:MAX_PER_KIND]
            if len(nodes) > MAX_PER_KIND:
                label = f"+{len(nodes) - MAX_PER_KIND} more {kind}"
                kept.append(Node(self._id("n"), label, nodes[0].shape, kind))
        group.nodes = kept
        for child in group.groups:
            self._cap(child)


def _walk(group: Group) -> list[Node]:
    out = list(group.nodes)
    for child in group.groups:
        out += _walk(child)
    return out


def build(result: ScanResult) -> Diagram:
    return _Builder(result).build()


# ---- Mermaid ---------------------------------------------------------------------------------

_SHAPES = {
    "entry": ('(["', '"])'),
    "compute": ('["', '"]'),
    "data": ('[("', '")]'),
    "queue": ('[/"', '"/]'),
    "external": ('{{"', '"}}'),
}


def _mm(text: str) -> str:
    return text.replace('"', "#quot;").replace("\n", " ")


def to_mermaid(diagram: Diagram) -> str:
    lines = [
        "flowchart LR",
        "  classDef risk fill:#fdecea,stroke:#c62828,stroke-width:3px,color:#000",
    ]

    def emit(group: Group, depth: int) -> None:
        if group.empty():
            return
        pad = "  " * depth
        lines.append(f'{pad}subgraph {group.id}["{_mm(group.label)}"]')
        for n in group.nodes:
            left, right = _SHAPES[n.shape]
            lines.append(f"{pad}  {n.id}{left}{_mm(n.label)}{right}")
        for child in group.groups:
            emit(child, depth + 1)
        lines.append(f"{pad}end")

    for g in diagram.groups:
        emit(g, 1)
    for src, dst, label in diagram.edges:
        lines.append(f'  {src} -->|"{_mm(label)}"| {dst}' if label else f"  {src} --> {dst}")
    risky = [n.id for n in diagram.nodes() if n.risk]
    if risky:
        lines.append(f"  class {','.join(risky)} risk")
    return "\n".join(lines) + "\n"


# ---- draw.io ---------------------------------------------------------------------------------

W, H, GAP, PAD, HEADER, COLS = 180, 60, 20, 20, 30, 4

_NODE_STYLE = {
    "entry": "rounded=1;arcSize=40;whiteSpace=wrap;html=1;fillColor=#dae8fc;strokeColor=#6c8ebf;",
    "compute": "rounded=0;whiteSpace=wrap;html=1;fillColor=#fff2cc;strokeColor=#d6b656;",
    "data": "shape=cylinder3;boundedLbl=1;size=8;whiteSpace=wrap;html=1;"
    "fillColor=#d5e8d4;strokeColor=#82b366;",
    "queue": "shape=parallelogram;perimeter=parallelogramPerimeter;whiteSpace=wrap;html=1;"
    "fillColor=#e1d5e7;strokeColor=#9673a6;",
    "external": "shape=hexagon;perimeter=hexagonPerimeter2;whiteSpace=wrap;html=1;"
    "fillColor=#f5f5f5;strokeColor=#666666;",
}
_GROUP_STYLE = {
    "edge": "swimlane;whiteSpace=wrap;html=1;startSize=30;fillColor=#dae8fc;"
    "swimlaneFillColor=#f7fbff;",
    "region": "swimlane;whiteSpace=wrap;html=1;startSize=30;fillColor=#f5f5f5;"
    "swimlaneFillColor=#fcfcfc;",
    "vpc": "swimlane;whiteSpace=wrap;html=1;startSize=30;dashed=1;fillColor=#d5e8d4;"
    "swimlaneFillColor=#f6fbf4;",
    "external": "swimlane;whiteSpace=wrap;html=1;startSize=30;fillColor=#eeeeee;",
}
_RISK = "strokeColor=#c62828;strokeWidth=3;"


def _size(group: Group) -> tuple[int, int]:
    n = len(group.nodes)
    rows = (n + COLS - 1) // COLS
    grid_w = min(n, COLS) * (W + GAP) - GAP if n else 0
    grid_h = rows * (H + GAP) - GAP if n else 0
    kids = [_size(g) for g in group.groups if not g.empty()]
    kids_w = sum(w for w, _ in kids) + GAP * (len(kids) - 1) if kids else 0
    kids_h = max((h for _, h in kids), default=0)
    inner_w = max(grid_w, kids_w, 160)
    inner_h = grid_h + (GAP if n and kids else 0) + kids_h
    return inner_w + 2 * PAD, inner_h + HEADER + 2 * PAD


def to_drawio(diagram: Diagram) -> str:
    cells: list[str] = []

    def cell(id_, value, style, parent, x, y, w, h):
        cells.append(
            f"<mxCell id={quoteattr(id_)} value={quoteattr(escape(value))} "
            f'style={quoteattr(style)} vertex="1" parent={quoteattr(parent)}>'
            f'<mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/></mxCell>'
        )

    def place(group: Group, parent: str, x: int, y: int) -> None:
        w, h = _size(group)
        cell(group.id, group.label, _GROUP_STYLE[group.kind], parent, x, y, w, h)
        for i, n in enumerate(group.nodes):
            nx = PAD + (i % COLS) * (W + GAP)
            ny = HEADER + PAD + (i // COLS) * (H + GAP)
            style = _NODE_STYLE[n.shape] + (_RISK if n.risk else "")
            cell(n.id, n.label, style, group.id, nx, ny, W, H)
        rows = (len(group.nodes) + COLS - 1) // COLS
        cy = HEADER + PAD + (rows * (H + GAP) if group.nodes else 0)
        cx = PAD
        for child in group.groups:
            if child.empty():
                continue
            place(child, group.id, cx, cy)
            cx += _size(child)[0] + GAP

    y = 0
    for g in diagram.groups:
        place(g, "1", 0, y)
        y += _size(g)[1] + 2 * GAP
    for i, (src, dst, label) in enumerate(diagram.edges):
        cells.append(
            f'<mxCell id="e{i}" value={quoteattr(escape(label))} '
            'style="edgeStyle=orthogonalEdgeStyle;rounded=1;html=1;endArrow=block;" edge="1" '
            f'parent="1" source={quoteattr(src)} target={quoteattr(dst)}>'
            '<mxGeometry relative="1" as="geometry"/></mxCell>'
        )
    body = "".join(cells)
    return (
        '<mxfile host="aws-handover"><diagram name="AWS account" id="aws-handover">'
        '<mxGraphModel dx="1200" dy="800" grid="1" gridSize="10" guides="1" tooltips="1" '
        'connect="1" arrows="1" fold="1" page="0" pageScale="1" math="0" shadow="0">'
        f'<root><mxCell id="0"/><mxCell id="1" parent="0"/>{body}</root>'
        "</mxGraphModel></diagram></mxfile>\n"
    )


LEGEND = (
    "Rounded: entry point (DNS, CDN, load balancer, API). Rectangle: compute. Cylinder: data "
    "store. Slanted: messaging. Hexagon: outside this account. **Red outline: has a takeover "
    "risk** (see above). Arrows come from configuration (DNS records, CloudFront origins, "
    "load balancer targets). Links from applications to databases are not visible in "
    "configuration, so they are not drawn."
)
