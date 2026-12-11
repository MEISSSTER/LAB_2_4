import math
import unittest

from password_generator import (
    PasswordPolicyError,
    calculate_entropy,
    generate_passphrase,
    generate_password,
    recommended_length,
)


class PasswordGeneratorTests(unittest.TestCase):
    def test_generated_password_meets_all_required_categories(self):
        password, entropy, pool_size = generate_password(target_entropy=256)

        self.assertGreaterEqual(len(password), 1)
        self.assertGreaterEqual(entropy, 256)
        self.assertTrue(any(character.islower() for character in password))
        self.assertTrue(any(character.isupper() for character in password))
        self.assertTrue(any(character.isdigit() for character in password))
        self.assertTrue(any(not character.isalnum() for character in password))
        self.assertGreater(pool_size, 80)

    def test_entropy_formula(self):
        self.assertAlmostEqual(
            calculate_entropy(32, 94),
            32 * math.log2(94),
        )

    def test_recommended_length_reaches_target(self):
        length = recommended_length(256, 94)
        entropy = calculate_entropy(length, 94)
        self.assertGreaterEqual(entropy, 256)

    def test_no_categories_is_rejected(self):
        with self.assertRaises(PasswordPolicyError):
            generate_password(
                lower=False,
                upper=False,
                digits=False,
                symbols=False,
            )

    def test_excluding_ambiguous_removes_them(self):
        password, _, _ = generate_password(
            length=41,
            exclude_ambiguous=True,
        )
        self.assertFalse(set(password).intersection("Il1O0o"))

    def test_low_entropy_is_rejected(self):
        with self.assertRaises(PasswordPolicyError):
            generate_password(target_entropy=53)

    def test_passphrase_reaches_target_entropy(self):
        passphrase, entropy, dictionary_size = generate_passphrase(
            word_count=None,
            separator="-",
            target_entropy=256,
        )
        self.assertGreaterEqual(entropy, 256)
        self.assertGreater(dictionary_size, 200)
        self.assertGreaterEqual(len(passphrase.split("-")), 32)

    def test_passphrase_custom_separator(self):
        passphrase, _, _ = generate_passphrase(
            word_count=32,
            separator=" ",
            target_entropy=128,
        )
        self.assertEqual(len(passphrase.split(" ")), 32)


if __name__ == "__main__":
    unittest.main()
