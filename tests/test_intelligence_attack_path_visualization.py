import pytest

from nexusai.intelligence.attack_path_visualization import render_attack_path_html
from nexusai.intelligence.attack_paths import analyze_evidence_backed_attack_paths
from nexusai.intelligence.relationships import AssetRelationship


def test_attack_path_html_shows_relationships_and_escapes_untrusted_names():
    paths = analyze_evidence_backed_attack_paths(
        (
            AssetRelationship("internet", "<web>", "reaches", "obs-1", ("ev-1",)),
            AssetRelationship("<web>", "admin", "controls", "obs-2", ("ev-2",)),
        ),
        start_assets=("internet",),
        target_assets=("admin",),
        source_by_observation_id={"obs-1": "scanner", "obs-2": "identity"},
    )
    output = render_attack_path_html(paths)

    assert "Evidence-backed attack-path candidates" in output
    assert "reaches" in output and "controls" in output
    assert "&lt;web&gt;" in output
    assert "<web>" not in output
    assert "not proof of exploitability" in output


def test_attack_path_visualization_rejects_oversized_or_invalid_inputs():
    with pytest.raises(TypeError, match="sequence"):
        render_attack_path_html("not-a-path")
    with pytest.raises(ValueError, match="max_paths"):
        render_attack_path_html((), max_paths=0)
