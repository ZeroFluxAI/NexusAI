"""Safe static HTML visualization for evidence-backed attack-path candidates."""
from __future__ import annotations

import html
from collections.abc import Sequence

from nexusai.intelligence.attack_paths import AttackPathCandidate


def render_attack_path_html(
    candidates: Sequence[AttackPathCandidate], *, max_paths: int = 100
) -> str:
    """Render supplied graph paths as escaped, non-executable HTML."""
    if not isinstance(candidates, Sequence) or isinstance(candidates, (str, bytes)):
        raise TypeError("candidates must be a sequence of AttackPathCandidate values.")
    if type(max_paths) is not int or not 1 <= max_paths <= 500:
        raise ValueError("max_paths must be an integer from 1 to 500.")
    if len(candidates) > max_paths:
        raise ValueError("Attack-path visualization exceeds max_paths.")
    if any(not isinstance(item, AttackPathCandidate) for item in candidates):
        raise TypeError("All candidates must be AttackPathCandidate instances.")

    cards = []
    for candidate in candidates:
        segments = []
        for index, asset in enumerate(candidate.assets):
            segments.append(
                '<span class="asset" title="Asset">'
                + html.escape(asset) + "</span>"
            )
            if index < len(candidate.relationship_types):
                relation = candidate.relationship_types[index]
                segments.append(
                    '<span class="edge" aria-label="relationship">'
                    + " —[" + html.escape(relation) + "]→ "
                    + "</span>"
                )
        source_text = ", ".join(candidate.source_names)
        evidence_text = ", ".join(candidate.evidence_ids)
        cards.append(
            '<article class="path"><h2>'
            + html.escape(candidate.entry_asset) + " → "
            + html.escape(candidate.target_asset) + "</h2>"
            + '<div class="chain">' + "".join(segments) + "</div>"
            + "<p>Evidence strength: " + html.escape(candidate.evidence_strength) + "</p>"
            + "<p>Sources: " + html.escape(source_text) + "</p>"
            + "<p>Evidence IDs: " + html.escape(evidence_text) + "</p>"
            + '<code>' + html.escape(candidate.path_id) + "</code></article>"
        )
    body = "".join(cards) or "<p>No evidence-backed paths were supplied.</p>"
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        "<title>NexusAI Attack Path Candidates</title><style>"
        "body{font:15px system-ui,sans-serif;background:#101820;color:#e8f0f5;padding:2rem}"
        "main{max-width:1100px;margin:auto}.path{background:#1b2b36;border:1px solid #365064;"
        "border-radius:10px;padding:1rem;margin:1rem 0}.chain{display:flex;flex-wrap:wrap;"
        "align-items:center;gap:.35rem}.asset{background:#164b50;border:1px solid #55e6c1;"
        "border-radius:6px;padding:.45rem}.edge{color:#9bdcff}p{color:#b7c7d2}"
        "code{overflow-wrap:anywhere}</style></head><body><main>"
        "<h1>Evidence-backed attack-path candidates</h1>"
        "<p>These are relationship paths, not proof of exploitability or confirmed attack routes.</p>"
        + body + "</main></body></html>"
    )
