import pytest

from qazaqshield.urlintel.analyzer import (
    ThreatMatch,
    analyze_url,
    combine_weights,
    damerau_levenshtein,
)


def codes(url: str) -> set[str]:
    return {f.code for f in analyze_url(url).findings}


def test_official_domain_scores_zero() -> None:
    a = analyze_url("https://kaspi.kz/shop/c/phones/")
    assert a.official_brand == "Kaspi.kz"
    assert a.score == 0.0


def test_official_subdomain() -> None:
    assert analyze_url("https://idp.egov.kz/idp/login").official_brand == "eGov.kz"


def test_cyrillic_homograph() -> None:
    a = analyze_url("http://kаspi.kz/login")  # Cyrillic а
    assert {"MIXED_SCRIPT_HOST", "HOMOGRAPH_OF_BRAND"} <= codes("http://kаspi.kz/login")
    assert a.impersonated_brand == "Kaspi.kz"
    assert a.score >= 0.8


def test_punycode_homograph() -> None:
    a = analyze_url("https://xn--80ak6aa92e.com")  # аррӏе.com
    assert a.host_unicode == "аррӏе.com"
    assert "HOMOGRAPH_OF_BRAND" in {f.code for f in a.findings}


@pytest.mark.parametrize(
    "url",
    [
        "https://kaspi-bonus.top/verify",
        "egov-kz.com",
        "https://www.halykbank.kz.secure-login.icu/auth",
        "https://kaspibonus.com",
    ],
)
def test_brand_in_unofficial_host(url: str) -> None:
    assert analyze_url(url).impersonated_brand is not None


def test_typosquat() -> None:
    assert "TYPOSQUAT_OF_BRAND" in codes("https://jusam.kz")


def test_unrelated_words_containing_brand_not_flagged() -> None:
    assert analyze_url("https://applebees.com").impersonated_brand is None


def test_userinfo_ip_port_executable() -> None:
    c = codes("http://user@192.168.0.1:8080/a.apk")
    assert {
        "USERINFO_IN_URL",
        "IP_LITERAL_HOST",
        "NON_PUBLIC_IP",
        "NONSTANDARD_PORT",
        "EXECUTABLE_DOWNLOAD",
    } <= c


def test_integer_ip_host() -> None:
    a = analyze_url("http://3232235777/")
    assert a.host == "192.168.1.1"
    assert "OBFUSCATED_IP_HOST" in {f.code for f in a.findings}


def test_shortener() -> None:
    assert "URL_SHORTENER" in codes("https://bit.ly/3xQ9kz")


def test_garbage_does_not_raise() -> None:
    for junk in ["http://[::1", "://", "http://", "a" * 3000, "http://%%%/", "javascript:alert(1)"]:
        analyze_url(junk)


def test_invalid_port_is_parse_error() -> None:
    assert "URL_PARSE_ERROR" in codes("http://example.com:99999/")


def test_threat_intel_match() -> None:
    def lookup(keys):  # type: ignore[no-untyped-def]
        return [ThreatMatch("test-feed", v, "phishing") for k, v in keys if v == "bad.example"]

    a = analyze_url("https://bad.example/x", lookup)
    assert a.threat_matches
    assert a.score >= 0.95


def test_combine_weights_bounds() -> None:
    assert combine_weights([]) == 0.0
    assert combine_weights([1.0, 0.2]) == 1.0
    assert combine_weights([0.5, 0.5]) == 0.75


def test_damerau() -> None:
    assert damerau_levenshtein("kaspi", "kapsi") == 1
    assert damerau_levenshtein("kaspi", "kaspi") == 0
    assert damerau_levenshtein("kaspi", "zzzzzzzzz", 2) == 3


@pytest.mark.parametrize(
    "url", ["http://127.1/", "http://0177.0.0.1/", "http://0x7f.0.0.1/", "http://2130706433/"]
)
def test_legacy_ip_forms_are_ip_hosts(url: str) -> None:
    r = analyze_url(url)
    codes = {f.code for f in r.findings}
    assert {"OBFUSCATED_IP_HOST", "IP_LITERAL_HOST", "NON_PUBLIC_IP"} <= codes
    assert r.host == "127.0.0.1"


@pytest.mark.parametrize(
    "url",
    ["https://olx.ua/d/", "https://beeline.ru/", "https://telegram.me/x", "https://www.olx.pl/"],
)
def test_brand_regional_domains_are_official(url: str) -> None:
    r = analyze_url(url)
    assert r.impersonated_brand is None
    assert r.official_brand is not None


@pytest.mark.parametrize("url", ["https://apply.com/", "https://email.com/", "https://cloud.com/"])
def test_dictionary_words_are_not_typosquats(url: str) -> None:
    r = analyze_url(url)
    assert r.impersonated_brand is None, r.findings


def test_real_typosquat_still_caught() -> None:
    assert analyze_url("https://appie.com/").impersonated_brand == "Apple"
    assert analyze_url("https://kaspl.kz/").impersonated_brand == "Kaspi.kz"


def test_every_finding_code_has_text_in_three_languages() -> None:
    import re
    from pathlib import Path

    from qazaqshield.engine.i18n import FINDINGS
    from qazaqshield.urlintel import analyzer

    source = Path(analyzer.__file__).read_text("utf-8")
    codes = set(re.findall(r'Finding\(\s*"([A-Z_]+)"', source))
    assert len(codes) >= 25
    assert codes <= set(FINDINGS), codes - set(FINDINGS)
    for code, texts in FINDINGS.items():
        assert set(texts) == {"kk", "ru", "en"}, code
        assert all(v.strip() for v in texts.values()), code


@pytest.mark.parametrize("locale", ["kk", "ru", "en"])
def test_brand_finding_text_is_localised(locale: str) -> None:
    from qazaqshield.engine.i18n import FINDINGS, finding_text

    r = analyze_url("https://kaspi.kz.evil.top/login")
    f = next(x for x in r.findings if x.code == "BRAND_IN_HOST")
    text = finding_text(f.code, f.args, locale)  # type: ignore[arg-type]
    assert "Kaspi.kz" in text
    assert text == FINDINGS["BRAND_IN_HOST"][locale].format(brand="Kaspi.kz")  # type: ignore[index]
