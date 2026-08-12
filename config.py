#!/usr/bin/env python3
"""
Configuration for Wi-Fi Security Auditor
"""

import os
from pathlib import Path

class Config:
    """Configuration settings"""

    # Default interface (change to your wireless adapter)
    DEFAULT_INTERFACE = "wlp0s20u3"

    # Scan duration (seconds)
    SCAN_DURATION = 30

    # Wordlist paths
    DEFAULT_WORDLIST = Path(__file__).parent / "passwords.txt"

    # Logging
    LOG_FILE = Path(__file__).parent / "audit.log"

    # Report settings
    REPORT_DIR = Path(__file__).parent / "reports"

    # Passive mode (no active attacks)
    PASSIVE_MODE = False

    # Maximum networks to process
    MAX_NETWORKS = 50

    @classmethod
    def create_dirs(cls):
        """Create necessary directories"""
        cls.REPORT_DIR.mkdir(exist_ok=True)

        # Create default wordlist if not exists
        if not cls.DEFAULT_WORDLIST.exists():
            from wordlist_generator import WordlistGenerator
            generator = WordlistGenerator()
            generator.save_wordlist(generator.generate_basic(), str(cls.DEFAULT_WORDLIST))
