import copy

from core.privacy import strip

_BASE = {
    "providerMetadata": {
        "orgId": "00000000-0000-4000-8000-000000000000",
        "shortName": "test-cna",
        "dateUpdated": "2024-06-01T12:00:00.000Z",
    },
    "dateAssigned": "2024-01-01T00:00:00.000Z",
    "datePublic": "2024-05-15T00:00:00.000Z",
    "source": {"CNA_chain": [{"type": "some", "role": "role"}]},
    "x_internal_notes": "This is internal",
    "x_tracking_id": "TRACK-123",
    "title": "A vulnerability",
    "descriptions": [{"lang": "en", "value": "A description."}],
    "affected": [
        {"vendor": "T", "product": "T", "versions": [{"version": "1.0", "status": "affected"}]}
    ],
    "problemTypes": [
        {
            "descriptions": [
                {"lang": "en", "description": "CWE-79", "cweId": "CWE-79", "type": "CWE"}
            ]
        }
    ],
    "references": [{"url": "https://example.com"}],
    "metrics": [
        {
            "cvssV3_1": {
                "version": "3.1",
                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "baseScore": 9.8,
                "baseSeverity": "CRITICAL",
            }
        }
    ],
    "solutions": [{"lang": "en", "value": "Upgrade."}],
    "credits": [{"lang": "en", "value": "Jane", "type": "finder"}],
    "taxonomyMappings": [
        {
            "taxonomyName": "ATT&CK",
            "taxonomyVersion": "13.1",
            "taxonomyRelations": [
                {
                    "taxonomyId": "T1190",
                    "relationshipName": "relies-on",
                    "relationshipValue": "CVE-2024-1",
                }
            ],
        }
    ],
    "impacts": [
        {
            "capecId": "CAPEC-66",
            "descriptions": [{"lang": "en", "value": "SQL Injection (CAPEC-66)."}],
        }
    ],
}


def test_strips_private_fields():
    stripped = strip(copy.deepcopy(_BASE))
    assert "providerMetadata" not in stripped
    assert "dateAssigned" not in stripped
    assert "datePublic" not in stripped
    assert "source" not in stripped


def test_strips_x_extensions():
    stripped = strip(copy.deepcopy(_BASE))
    assert "x_internal_notes" not in stripped
    assert "x_tracking_id" not in stripped


def test_keeps_vulnerability_content():
    stripped = strip(copy.deepcopy(_BASE))
    assert "title" in stripped
    assert "descriptions" in stripped
    assert "affected" in stripped
    assert "problemTypes" in stripped
    assert "references" in stripped
    assert "metrics" in stripped
    assert "solutions" in stripped
    assert "credits" in stripped
    assert "taxonomyMappings" in stripped
    assert "impacts" in stripped


def test_does_not_mutate_original():
    original = copy.deepcopy(_BASE)
    stripped = strip(original)
    assert "providerMetadata" in original
    assert "x_internal_notes" in original
    assert "providerMetadata" not in stripped


def test_x_with_dot_not_stripped():
    cna = copy.deepcopy(_BASE)
    cna["x_vendor.custom"] = "should stay"
    stripped = strip(cna)
    assert "x_vendor.custom" in stripped
