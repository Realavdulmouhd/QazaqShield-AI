from qazaqshield.urlintel.extract import extract_urls, refang


def test_scheme_and_bare_domains() -> None:
    urls = extract_urls("Go to https://kaspi.kz/a and also egov-kz.com/verify now.")
    assert urls == ["https://kaspi.kz/a", "egov-kz.com/verify"]


def test_defanged() -> None:
    assert refang("hxxps://evil[.]com/x") == "https://evil.com/x"
    assert extract_urls("hxxp://evil[.]top/login") == ["http://evil.top/login"]


def test_ignores_non_domains_and_emails() -> None:
    assert extract_urls("т.е. см. п.5, version 1.2.3, mail me at a@b.com") == []


def test_cyrillic_idn() -> None:
    assert extract_urls("сайт https://пример.рф/путь") == ["https://пример.рф/путь"]


def test_trailing_punctuation_stripped() -> None:
    assert extract_urls("(see https://a.kz/x).") == ["https://a.kz/x"]


def test_cap_on_number_of_urls() -> None:
    text = " ".join(f"https://h{i}.com" for i in range(200))
    assert len(extract_urls(text)) == 50


def test_guillemets_around_a_link_are_not_part_of_it() -> None:
    found = extract_urls("Перейдите по ссылке \u00abhttps://halyk-bonus.top/pay\u00bb срочно")
    assert found == ["https://halyk-bonus.top/pay"]
