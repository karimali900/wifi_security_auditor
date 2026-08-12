#!/usr/bin/env python3
"""
Wordlist generator for Wi-Fi dictionary attacks
Creates custom dictionaries based on target information
"""

import itertools
import os
from typing import List, Set

class WordlistGenerator:
    """
    Generate custom wordlists for dictionary attacks
    """

    def __init__(self):
        self.common_passwords = [
            "password", "123456", "123456789", "qwerty", "abc123",
            "password1", "admin", "letmein", "welcome", "monkey",
            "dragon", "master", "sunshine", "iloveyou", "fuckyou",
            "696969", "mustang", "access", "shadow", "ashley",
            "baseball", "michael", "football", "jesus", "michael",
            "ninja", "whatever", "superman", "trustno1", "hello"
        ]

        self.common_numbers = [str(i).zfill(3) for i in range(1000)]  # 000-999

        self.special_chars = ["!", "@", "#", "$", "%", "^", "&", "*", "?", "+", "="]

        self.common_years = [str(y) for y in range(1950, 2030)]

    def generate_basic(self) -> List[str]:
        """Generate basic wordlist with common passwords"""
        return self.common_passwords.copy()

    def generate_with_variations(self, base_words: List[str]) -> Set[str]:
        """
        Generate word variations (capitalization, numbers, special chars)
        """
        variations = set()

        for word in base_words:
            # Original
            variations.add(word)

            # Capitalized
            variations.add(word.capitalize())

            # Uppercase
            variations.add(word.upper())

            # With numbers appended
            for num in self.common_numbers[:100]:  # 000-099
                variations.add(f"{word}{num}")
                variations.add(f"{num}{word}")

            # With years
            for year in self.common_years:
                variations.add(f"{word}{year}")
                variations.add(f"{word}@{year}")
                variations.add(f"{word}_{year}")

            # With special characters
            for char in self.special_chars:
                variations.add(f"{word}{char}")
                variations.add(f"{char}{word}")
                variations.add(f"{word}{char}{word}")

        return variations

    def generate_from_ssid(self, ssid: str) -> Set[str]:
        """
        Generate password candidates based on SSID
        """
        candidates = set()

        # Clean SSID
        clean = ''.join(c for c in ssid if c.isalnum())

        if len(clean) > 2:
            # Basic variations
            candidates.add(clean)
            candidates.add(clean.lower())
            candidates.add(clean.upper())
            candidates.add(clean.capitalize())

            # With numbers
            for num in self.common_numbers[:50]:
                candidates.add(f"{clean}{num}")
                candidates.add(f"{num}{clean}")

            # With year
            for year in self.common_years:
                candidates.add(f"{clean}{year}")

            # Common substitutions
            substitutions = {
                'a': '@', 'A': '@',
                'e': '3', 'E': '3',
                'i': '1', 'I': '1',
                'o': '0', 'O': '0',
                's': '$', 'S': '$',
                't': '7', 'T': '7'
            }

            for orig, repl in substitutions.items():
                candidates.add(clean.replace(orig, repl))

        return candidates

    def generate_combined(self, base_words: List[str], target_ssid: str) -> List[str]:
        """
        Generate comprehensive wordlist combining all methods
        """
        all_candidates = set()

        # Add base words
        all_candidates.update(self.generate_basic())

        # Add variations
        all_candidates.update(self.generate_with_variations(base_words))

        # Add SSID-based candidates
        if target_ssid:
            all_candidates.update(self.generate_from_ssid(target_ssid))

        # Add common patterns
        patterns = [
            ("password", "123"),
            ("admin", "admin"),
            ("default", "default"),
            ("wifi", "wifi"),
            ("guest", "guest"),
            ("user", "user"),
        ]

        for p1, p2 in patterns:
            all_candidates.add(f"{p1}{p2}")
            all_candidates.add(f"{p2}{p1}")
            all_candidates.add(f"{p1}@{p2}")

        return list(all_candidates)

    def save_wordlist(self, wordlist: List[str], filename: str = "passwords.txt"):
        """Save wordlist to file"""
        # Remove duplicates and sort
        unique = sorted(set(wordlist))

        with open(filename, 'w') as f:
            for word in unique:
                f.write(f"{word}\n")

        print(f"✅ Wordlist saved to {filename} ({len(unique)} entries)")
        return filename


def main():
    """CLI entry point"""
    import argparse

    parser = argparse.ArgumentParser(description="Wi-Fi Wordlist Generator")
    parser.add_argument("-o", "--output", default="passwords.txt",
                       help="Output file name (default: passwords.txt)")
    parser.add_argument("-s", "--ssid", help="Target SSID for custom generation")
    parser.add_argument("-w", "--words", help="Comma-separated base words")

    args = parser.parse_args()

    generator = WordlistGenerator()

    base_words = []
    if args.words:
        base_words = [w.strip() for w in args.words.split(',')]
    else:
        base_words = generator.common_passwords

    print(f"📝 Generating wordlist with {len(base_words)} base words...")

    wordlist = generator.generate_combined(base_words, args.ssid)

    generator.save_wordlist(wordlist, args.output)


if __name__ == "__main__":
    main()
