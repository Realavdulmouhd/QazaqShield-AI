import pytest

from qazaqshield.engine.langid import identify


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Сәлеметсіз бе! Сіздің аккаунтыңызға бөгде кіру байқалды.", "kk"),
        ("Құрметті клиент, жеке кабинетіңіз бұғатталады.", "kk"),
        ("Здравствуйте, ваш аккаунт будет заблокирован сегодня.", "ru"),
        ("Уважаемый клиент, подтвердите данные по ссылке.", "ru"),
        ("Your account will be suspended, please verify your details.", "en"),
        ("Сәлем! Завтра пара отменяется, ертең кітапханада дайындаламыз, окей?", "mixed"),
        ("Сіздің атыңызға кредит оформляют, ақшаны безопасный счёт аударыңыз", "mixed"),
        ("Búgin keshke kezdesemiz, sen de kel", "kk"),  # Kazakh Latin alphabet
    ],
)
def test_identify(text: str, expected: str) -> None:
    assert identify(text).language == expected


def test_unsupported_script_is_unknown() -> None:
    r = identify("你好，我们明天见")
    assert r.language == "unknown"
    assert r.unsupported_script_share > 0.5


def test_empty_and_digits_unknown() -> None:
    assert identify("").language == "unknown"
    assert identify("12345 678").language == "unknown"


def test_urls_do_not_vote() -> None:
    r = identify("Перейдите https://kaspi-bonus.top/verify-your-account-now")
    assert r.language == "ru"


def test_distribution_sums_to_one() -> None:
    r = identify("Сәлем, привет, hello there")
    assert abs(sum(r.distribution.values()) - 1.0) < 1e-3
