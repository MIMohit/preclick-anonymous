"""Provenance graph (item -> files -> processes -> stages) for figures. Detector-side only."""
from __future__ import annotations

import networkx as nx

from pc2.common.schema import DetectedEvent, Observation


def provenance_graph(detected, observations=None) -> nx.DiGraph:
    g = nx.DiGraph()
    obs = {}
    for o in observations or []:
        o = o if isinstance(o, Observation) else Observation(**o)
        obs[o.obs_id] = o
    for e in detected:
        e = e if isinstance(e, DetectedEvent) else DetectedEvent(**e)
        item = e.item or "unbound"
        g.add_node(("item", item), kind="item", label=item)
        st = ("stage", item, e.stage)
        g.add_node(st, kind="stage", label=e.stage, t_boot_ns=e.t_boot_ns, p=e.p, conf=e.label)
        proc = e.process or e.package
        if proc:
            pn = ("proc", proc)
            g.add_node(pn, kind="process", label=proc)
            g.add_edge(pn, st, rel="performed")
        for oid in e.detail.get("obs_ids", []):
            o = obs.get(oid)
            path = o and (o.device_path or o.artifact_path)
            if path:
                fn = ("file", path)
                g.add_node(fn, kind="file", label=path.rsplit("/", 1)[-1])
                g.add_edge(("item", item), fn, rel="materialised_as")
                g.add_edge(fn, pn if proc else st, rel="read_by" if proc else "evidences")
        if not proc:
            g.add_edge(("item", item), st, rel="underwent")
    return g


def to_dot(g: nx.DiGraph) -> str:
    lines = ["digraph provenance {", "  rankdir=LR;"]
    ids = {n: f"n{i}" for i, n in enumerate(g.nodes)}
    shape = {"item": "box", "file": "note", "process": "ellipse", "stage": "diamond"}
    for n, d in g.nodes(data=True):
        lines.append(f'  {ids[n]} [label="{d.get("label", "")}", shape={shape.get(d.get("kind"), "box")}];')
    for a, b, d in g.edges(data=True):
        lines.append(f'  {ids[a]} -> {ids[b]} [label="{d.get("rel", "")}"];')
    lines.append("}")
    return "\n".join(lines)
