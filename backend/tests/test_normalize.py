from qazaqshield.engine.normalize import mixed_script_words, normalize, skeleton


def test_zero_width_removed_and_counted() -> None:
    n = normalize("па\u200bроль из С\u200cМС")
    assert n.text == "пароль из СМС"
    assert n.signals.zero_width_chars == 2


def test_bidi_controls_detected() -> None:
    n = normalize("invoice\u202egpj.exe")
    assert n.signals.bidi_controls == 1
    assert "\u202e" not in n.text


def test_mixed_script_word_detected() -> None:
    # 'Kаspi' with Cyrillic 'а'
    assert mixed_script_words("Kаspi bonus") == ["Kаspi"]


def test_pure_kazakh_is_not_mixed() -> None:
    assert mixed_script_words("Сәлеметсіз бе, құрметті клиент") == []


def test_fullwidth_folded_by_nfkc() -> None:
    n = normalize("ｐａｙｐａｌ")
    assert n.text == "paypal"
    assert n.signals.fullwidth_or_compat_chars == 6


def test_skeleton_folds_cyrillic_lookalikes() -> None:
    assert skeleton("КАSРІ") == skeleton("kaspi")


def test_empty_input() -> None:
    n = normalize("")
    assert n.text == ""
    assert not n.signals.any


def test_latin_lookalikes_in_cyrillic_words_are_repaired() -> None:
    n = normalize("Этo бaнк. Нaзoвитe кoд")
    assert n.text == "Это банк. Назовите код"
    # The signal is measured before the repair, so the trick is still reported.
    assert "бaнк" in n.signals.mixed_script_words


def test_mostly_latin_words_keep_their_letters() -> None:
    assert normalize("Kаspi Wi-Fi").text == "Kаspi Wi-Fi"


def test_spaced_letters_are_joined_at_double_spaces() -> None:
    n = normalize("Н а з о в и т е  к о д из смс")
    assert n.text == "Назовите код из смс"
    assert n.signals.spaced_letter_runs == 2


def test_short_words_in_ordinary_russian_are_not_joined() -> None:
    n = normalize("я и он пришли")
    assert n.text == "я и он пришли"
    assert n.signals.spaced_letter_runs == 0
