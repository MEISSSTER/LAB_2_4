import math
import secrets
import string
from typing import Optional


LOWER = string.ascii_lowercase
UPPER = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?"
AMBIGUOUS = set("Il1O0o")

PASSPHRASE_WORDS = tuple(dict.fromkeys("""
лес море ветер солнце река берег поле камень звезда облако дождь туман
дом сад яблоко медведь волк лиса орел сокол рыба ветерок капля снег
остров книга ручка лампа мост дорога путь город улица двор парк лесник
рыцарь замок башня ключ окно дверь стол стул окно фонарь тетрадь письмо
утро вечер ночь день час месяц год зима весна лето осень север юг запад
восток утес долина холм озеро ручей океан пляж маяк корабль парус якорь
печка свеча огонь дрова уголь пар мяч шары ковер коврик кресло диван
чай кофе молоко хлеб сыр масло мед соль перец масло суп борщ пирог
цветок трава лист дуб сосна клен береза ель клен гриб орех ягода малина
лимон груша вишня слива арбуз melon дыня апельсин ананас банан
сердце душа мысль слово речь голос песня танец игра мечта надежда вера
сила смелость дружба мир труд работа ученье знание память опыт идея
зелень синь синева красный синий зеленый желтый белый черный серый
быстрый тихий теплый холодный светлый яркий мягкий твердый чистый мудрый
малый большой новый старый дальний близкий добрый строгий умный смелый
корона кольцо монета часы стрелка стрелка радиус круг квадрат куб шар
скала пещера тропа след следы следопыт охотник рюкзак карта компас
флаг звено батальон отряд группа команда команда сервер сеть модуль код
""".replace("melon", "мелон").split()))


class PasswordPolicyError(ValueError):
    pass


def build_character_pool(
    lower: bool = True,
    upper: bool = True,
    digits: bool = True,
    symbols: bool = True,
    exclude_ambiguous: bool = False,
) -> str:
    pool_parts = []
    if lower:
        pool_parts.append(LOWER)
    if upper:
        pool_parts.append(UPPER)
    if digits:
        pool_parts.append(DIGITS)
    if symbols:
        pool_parts.append(SYMBOLS)

    pool = "".join(dict.fromkeys("".join(pool_parts)))
    if not pool:
        raise PasswordPolicyError("Выберите хотя бы одну категорию символов.")
    if exclude_ambiguous:
        pool = "".join(character for character in pool if character not in AMBIGUOUS)
    if not pool:
        raise PasswordPolicyError("После исключения неоднозначных символов не осталось символов.")
    return pool


def calculate_entropy(length: int, pool_size: int) -> float:
    if length < 1:
        raise PasswordPolicyError("Длина пароля должна быть положительной.")
    if pool_size < 2:
        raise PasswordPolicyError("Размер алфавита должен быть не меньше 2 символов.")
    return length * math.log2(pool_size)


def required_categories(
    lower: bool,
    upper: bool,
    digits: bool,
    symbols: bool,
    exclude_ambiguous: bool = False,
) -> list[str]:
    categories = [
        (lower, LOWER),
        (upper, UPPER),
        (digits, DIGITS),
        (symbols, SYMBOLS),
    ]
    result = []
    for enabled, category in categories:
        if enabled:
            available = "".join(
                character for character in category
                if not exclude_ambiguous or character not in AMBIGUOUS
            )
            if not available:
                raise PasswordPolicyError(
                    "Для одной из выбранных категорий не осталось допустимых символов."
                )
            result.append(available)
    if not result:
        raise PasswordPolicyError("Выберите хотя бы одну категорию символов.")
    return result


def recommended_length(target_entropy: float, pool_size: int) -> int:
    if target_entropy <= 0:
        raise PasswordPolicyError("Целевая энтропия должна быть положительной.")
    if pool_size < 2:
        raise PasswordPolicyError("Размер алфавита должен быть не меньше 2 символов.")
    return max(1, math.ceil(target_entropy / math.log2(pool_size)))


def generate_password(
    length: Optional[int] = None,
    target_entropy: float = 256.0,
    lower: bool = True,
    upper: bool = True,
    digits: bool = True,
    symbols: bool = True,
    exclude_ambiguous: bool = False,
) -> tuple[str, float, int]:
    if target_entropy < 128:
        raise PasswordPolicyError(
            "Минимальная энтропия для этого генератора: 128 бит."
        )
    pool = build_character_pool(
        lower, upper, digits, symbols, exclude_ambiguous
    )
    categories = required_categories(
        lower, upper, digits, symbols, exclude_ambiguous
    )

    if length is None:
        length = recommended_length(target_entropy, len(pool))
    entropy = calculate_entropy(length, len(pool))
    if entropy < target_entropy:
        raise PasswordPolicyError(
            f"Для указанной длины энтропия составляет {entropy:.1f} бит. "
            f"Нужно минимум {recommended_length(target_entropy, len(pool))} символов."
        )
    if length < len(categories):
        raise PasswordPolicyError(
            f"Минимальная длина для обязательных категорий: {len(categories)}."
        )

    password_characters = [
        secrets.choice(category)
        for category in categories
    ]
    password_characters.extend(
        secrets.choice(pool)
        for _ in range(length - len(password_characters))
    )

    for index in range(len(password_characters) - 1, 0, -1):
        swap_index = secrets.randbelow(index + 1)
        password_characters[index], password_characters[swap_index] = (
            password_characters[swap_index],
            password_characters[index],
        )

    password = "".join(password_characters)
    return password, entropy, len(pool)


def generate_passphrase(
    word_count: Optional[int] = None,
    separator: str = "-",
    target_entropy: float = 256.0,
) -> tuple[str, float, int]:
    if target_entropy < 128:
        raise PasswordPolicyError(
            "Минимальная энтропия для этого генератора: 128 бит."
        )
    if separator == "":
        raise PasswordPolicyError("Разделитель не должен быть пустым.")
    if len(PASSPHRASE_WORDS) < 2:
        raise PasswordPolicyError("Словарь парольной фразы слишком мал.")

    words_per_entropy = math.log2(len(PASSPHRASE_WORDS))
    if word_count is None:
        word_count = max(1, math.ceil(target_entropy / words_per_entropy))
    if word_count < 1:
        raise PasswordPolicyError("Количество слов должно быть положительным.")

    entropy = word_count * words_per_entropy
    if entropy < target_entropy:
        raise PasswordPolicyError(
            f"Для указанного количества слов энтропия составляет {entropy:.1f} бит. "
            f"Нужно минимум {math.ceil(target_entropy / words_per_entropy)} слов."
        )

    words = [secrets.choice(PASSPHRASE_WORDS) for _ in range(word_count)]
    return separator.join(words), entropy, len(PASSPHRASE_WORDS)

