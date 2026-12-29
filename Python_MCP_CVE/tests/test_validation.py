import pytest

from cve_mcp import validation as v
from cve_mcp.sources import osv


@pytest.mark.parametrize("raw,expected", [
    ("CVE-2021-44228", "CVE-2021-44228"),
    ("  cve-2021-44228 ", "CVE-2021-44228"),
    ("CVE-2024-123456", "CVE-2024-123456"),
])
def test_cve_id_accepts_and_normalises(raw, expected):
    assert v.cve_id(raw) == expected


@pytest.mark.parametrize("raw", [
    "", "CVE-2021-1", "CVE-21-44228", "CVE-2021-44228/../x", "CVE-2021-44228?x=1", "CVE 2021 44228",
    "GHSA-aaaa-bbbb-cccc", "CVE-2021-44228\nCVE-2021-44229", "../../etc/passwd", None, 12345,
])
def test_cve_id_rejects_everything_else(raw):
    with pytest.raises(v.ValidationError) as err:
        v.cve_id(raw)
    assert "CVE" in str(err.value)


def test_cve_list_dedupes_splits_and_caps():
    assert v.cve_list("cve-2021-44228, CVE-2021-44228 CVE-2014-0160") == ["CVE-2021-44228", "CVE-2014-0160"]
    assert v.cve_list(["CVE-2021-44228"]) == ["CVE-2021-44228"]
    with pytest.raises(v.ValidationError):
        v.cve_list("")
    with pytest.raises(v.ValidationError):
        v.cve_list([f"CVE-2021-{n:04d}" for n in range(1000, 1051)])  # 51 IDs
    with pytest.raises(v.ValidationError):
        v.cve_list("CVE-2021-44228,not-a-cve")


def test_ghsa_and_advisory_ids():
    assert v.ghsa_id("GHSA-JFH8-C2JP-5V3Q") == "GHSA-jfh8-c2jp-5v3q"
    for bad in ("GHSA-x/../../user", "GHSA-jfh8-c2jp", "GHSA-aaaa-aaaa-aaaa"):  # 'a' is not in GHSA's alphabet
        with pytest.raises(v.ValidationError):
            v.ghsa_id(bad)
    assert v.advisory_id("cve-2021-44228") == ("cve", "CVE-2021-44228")
    assert v.advisory_id("GHSA-jfh8-c2jp-5v3q")[0] == "ghsa"


def test_cwe_number_only_digits_reach_urls():
    assert v.cwe_number("CWE-79") == 79 and v.cwe_number("79") == 79 and v.cwe_number(79) == 79
    for bad in ("../cwe/top25", "79/../../x", "CWE-abc", "", "CWE-1234567", True):
        with pytest.raises(v.ValidationError):
            v.cwe_number(bad)


def test_ip_must_be_public():
    assert v.ip_address("8.8.8.8") == "8.8.8.8"
    for bad in ("10.0.0.1", "192.168.1.1", "127.0.0.1", "not-an-ip", "../cves", "8.8.8.8/32"):
        with pytest.raises(v.ValidationError):
            v.ip_address(bad)


def test_bounded_int_and_probability():
    assert v.bounded_int(None, "limit", 20, 1, 100) == 20
    assert v.bounded_int(5, "limit", 20, 1, 100) == 5
    for bad in (0, 101, "5", 2.5, True):
        with pytest.raises(v.ValidationError):
            v.bounded_int(bad, "limit", 20, 1, 100)
    assert v.probability(0.5, "p") == 0.5
    with pytest.raises(v.ValidationError):
        v.probability(1.5, "p")


def test_date_range_needs_both_ends_and_120_days():
    assert v.date_range(None, None) is None
    with pytest.raises(v.ValidationError, match="together"):
        v.date_range("2024-01-01", None)
    with pytest.raises(v.ValidationError, match="Invalid start_date"):
        v.date_range("last week", "2024-01-10")
    with pytest.raises(v.ValidationError, match="earlier"):
        v.date_range("2024-02-01", "2024-01-01")
    with pytest.raises(v.ValidationError, match="120"):
        v.date_range("2024-01-01", "2024-06-01")
    start, end = v.date_range("2024-01-01", "2024-03-01T00:00:00Z")
    assert v.nvd_time(start) == "2024-01-01T00:00:00.000" and v.nvd_time(end) == "2024-03-01T00:00:00.000"


def test_text_choice_and_cpe_style_names():
    assert v.text("  log4j ", "keyword") == "log4j"
    for bad in ("", "   ", "x" * 201, "a\x00b"):
        with pytest.raises(v.ValidationError):
            v.text(bad, "keyword")
    assert v.choice("high", ("HIGH", "LOW"), "severity") == "HIGH"
    with pytest.raises(v.ValidationError):
        v.choice("urgent", ("HIGH", "LOW"), "severity")
    assert v.vendor_or_product("Apache Software", "vendor") == "apache_software"
    with pytest.raises(v.ValidationError):
        v.vendor_or_product("apache:log4j", "vendor")


def test_cpe_purl_osv_ids_and_ecosystems():
    assert v.cpe23("cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*")
    for bad in ("cpe:/a:apache:log4j", "cpe:2.3:a:apache:log4j; DROP", "https://evil"):
        with pytest.raises(v.ValidationError):
            v.cpe23(bad)
    assert v.purl("pkg:npm/lodash@4.17.15")
    with pytest.raises(v.ValidationError):
        v.purl("npm:lodash")
    assert v.osv_id("GHSA-jfh8-c2jp-5v3q") and v.osv_id("PYSEC-2021-1")
    with pytest.raises(v.ValidationError):
        v.osv_id("../vulns")
    assert osv.ecosystem_name("pypi") == "PyPI" and osv.ecosystem_name("debian:12") == "Debian:12"
    with pytest.raises(v.ValidationError):
        osv.ecosystem_name("windows")
