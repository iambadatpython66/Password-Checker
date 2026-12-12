#!/usr/bin/env python3
"""
Terminal-based Password Strength Checker
- Analyzes password strength using entropy calculation
- Estimates time to crack based on attack scenarios
- Suggests strong passwords using a formula
"""

import math
import secrets
import string
import sys
import time
from dataclasses import dataclass
from enum import Enum
from typing import List, Optional


class Color:
    """ANSI color codes for terminal output"""
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'
    BOLD = '\033[1m'
    RESET = '\033[0m'
    DIM = '\033[2m'


class StrengthLevel(Enum):
    VERY_WEAK = ("Very Weak", Color.RED)
    WEAK = ("Weak", Color.RED)
    FAIR = ("Fair", Color.YELLOW)
    GOOD = ("Good", Color.BLUE)
    STRONG = ("Strong", Color.GREEN)
    VERY_STRONG = ("Very Strong", Color.GREEN + Color.BOLD)

    def __init__(self, label: str, color: str):
        self.label = label
        self.color = color


@dataclass
class AttackScenario:
    name: str
    guesses_per_second: float
    description: str


# Realistic attack scenarios
ATTACK_SCENARIOS = [
    AttackScenario(
        "Online Throttled (10/sec)",
        10,
        "Rate-limited online login attempts"
    ),
    AttackScenario(
        "Online Unthrottled (100/sec)",
        100,
        "Unprotected online login form"
    ),
    AttackScenario(
        "Offline Slow Hash (10K/sec)",
        10_000,
        "PBKDF2/bcrypt/scrypt with high iterations"
    ),
    AttackScenario(
        "Offline Fast Hash (1B/sec)",
        1_000_000_000,
        "MD5/SHA1/SHA256 (no salt, GPU)"
    ),
    AttackScenario(
        "Offline GPU Cluster (100B/sec)",
        100_000_000_000,
        "Dedicated cracking rig (8x RTX 4090)"
    ),
    AttackScenario(
        "State-Level (10T/sec)",
        10_000_000_000_000,
        "Nation-state resources, custom ASICs"
    ),
]


def format_time(seconds: float) -> str:
    """Format seconds into human-readable time"""
    if seconds < 1:
        return f"{seconds * 1000:.1f} ms"
    elif seconds < 60:
        return f"{seconds:.1f} seconds"
    elif seconds < 3600:
        return f"{seconds / 60:.1f} minutes"
    elif seconds < 86400:
        return f"{seconds / 3600:.1f} hours"
    elif seconds < 31536000:
        return f"{seconds / 86400:.1f} days"
    elif seconds < 31536000000:
        return f"{seconds / 31536000:.1f} years"
    else:
        return "> 10,000 years"


def calculate_entropy(password: str) -> float:
    """
    Calculate password entropy in bits using the formula:
    Entropy = log2(N^L) = L * log2(N)
    where N = character pool size, L = password length
    """
    if not password:
        return 0.0

    # Determine character pool
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(c in string.punctuation for c in password)

    pool_size = 0
    if has_lower:
        pool_size += 26
    if has_upper:
        pool_size += 26
    if has_digit:
        pool_size += 10
    if has_symbol:
        pool_size += len(string.punctuation)  # 32 symbols

    # If somehow no chars detected (shouldn't happen), use full pool
    if pool_size == 0:
        pool_size = 94

    length = len(password)
    entropy = length * math.log2(pool_size)
    return entropy


def estimate_crack_time(entropy_bits: float, guesses_per_second: float) -> float:
    """Estimate time to crack in seconds (average case = half the keyspace)"""
    if guesses_per_second <= 0:
        return float('inf')
    # Average guesses needed = 2^(entropy - 1)
    avg_guesses = 2 ** (entropy_bits - 1)
    return avg_guesses / guesses_per_second


def get_strength_level(entropy: float) -> StrengthLevel:
    """Determine strength level based on entropy bits"""
    if entropy < 28:
        return StrengthLevel.VERY_WEAK
    elif entropy < 36:
        return StrengthLevel.WEAK
    elif entropy < 60:
        return StrengthLevel.FAIR
    elif entropy < 72:
        return StrengthLevel.GOOD
    elif entropy < 100:
        return StrengthLevel.STRONG
    else:
        return StrengthLevel.VERY_STRONG


def analyze_password(password: str) -> dict:
    """Full analysis of a password"""
    entropy = calculate_entropy(password)
    strength = get_strength_level(entropy)

    # Character composition analysis
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(c in string.punctuation for c in password)

    # Check for common patterns
    patterns = []
    if len(password) < 8:
        patterns.append("Too short (minimum 8 characters recommended)")
    if password.lower() in ['password', '123456', 'qwerty', 'admin', 'letmein']:
        patterns.append("Common password - easily guessed")
    if any(password[i:i+3].isdigit() and int(password[i:i+3]) in range(100) for i in range(len(password)-2)):
        patterns.append("Contains sequential numbers")
    if len(set(password)) < len(password) * 0.5:
        patterns.append("Low character diversity (repeated characters)")

    # Calculate pool size
    pool_size = 0
    if has_lower:
        pool_size += 26
    if has_upper:
        pool_size += 26
    if has_digit:
        pool_size += 10
    if has_symbol:
        pool_size += 32

    return {
        'password': password,
        'length': len(password),
        'entropy': entropy,
        'strength': strength,
        'pool_size': pool_size,
        'has_lower': has_lower,
        'has_upper': has_upper,
        'has_digit': has_digit,
        'has_symbol': has_symbol,
        'patterns': patterns,
    }


def print_analysis(analysis: dict):
    """Print formatted password analysis"""
    p = analysis['password']
    entropy = analysis['entropy']
    strength = analysis['strength']

    print(f"\n{Color.BOLD}{'=' * 60}{Color.RESET}")
    print(f"{Color.BOLD}PASSWORD ANALYSIS{Color.RESET}")
    print(f"{Color.BOLD}{'=' * 60}{Color.RESET}")

    # Mask password for display
    masked = '*' * len(p)
    print(f"\nPassword: {Color.DIM}{masked}{Color.RESET} ({analysis['length']} characters)")
    print(f"Entropy:  {Color.BOLD}{entropy:.1f} bits{Color.RESET}")
    print(f"Strength: {strength.color}{strength.label}{Color.RESET}")
    print(f"Charset:  {analysis['pool_size']} characters "
          f"({'lower' if analysis['has_lower'] else ''}"
          f"{' upper' if analysis['has_upper'] else ''}"
          f"{' digit' if analysis['has_digit'] else ''}"
          f"{' symbol' if analysis['has_symbol'] else ''})")

    if analysis['patterns']:
        print(f"\n{Color.YELLOW}⚠ Issues found:{Color.RESET}")
        for pattern in analysis['patterns']:
            print(f"  • {pattern}")

    # Crack time table
    print(f"\n{Color.BOLD}Estimated Time to Crack (Average Case):{Color.RESET}")
    print(f"{'Scenario':<30} {'Guesses/sec':>15} {'Time to Crack':>20}")
    print(f"{'-' * 65}")

    for scenario in ATTACK_SCENARIOS:
        crack_time = estimate_crack_time(entropy, scenario.guesses_per_second)
        time_str = format_time(crack_time)

        # Color code based on time
        if crack_time < 1:
            time_color = Color.RED
        elif crack_time < 3600:
            time_color = Color.RED
        elif crack_time < 86400:
            time_color = Color.YELLOW
        elif crack_time < 31536000:
            time_color = Color.BLUE
        else:
            time_color = Color.GREEN

        print(f"{scenario.name:<30} {scenario.guesses_per_second:>15,} {time_color}{time_str:>20}{Color.RESET}")

    print(f"\n{Color.DIM}Note: Times shown are average (50% probability). "
          f"Worst case = 2x average.{Color.RESET}")


def generate_password_formula(length: int = 16,
                               use_upper: bool = True,
                               use_lower: bool = True,
                               use_digits: bool = True,
                               use_symbols: bool = True,
                               exclude_ambiguous: bool = True) -> str:
    """
    Generate a strong password using a configurable formula.

    Formula: Random selection from character pools with guaranteed
    inclusion of at least one character from each selected pool.
    """
    # Define character pools
    lower = 'abcdefghijklmnopqrstuvwxyz'
    upper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
    digits = '0123456789'
    symbols = '!@#$%^&*()_+-=[]{}|;:,.<>?'

    # Remove ambiguous characters if requested
    if exclude_ambiguous:
        ambiguous = 'il1Lo0O'
        lower = ''.join(c for c in lower if c not in ambiguous)
        upper = ''.join(c for c in upper if c not in ambiguous)
        digits = ''.join(c for c in digits if c not in ambiguous)
        symbols = ''.join(c for c in symbols if c not in ambiguous)

    pools = []
    required_chars = []

    if use_lower:
        pools.append(lower)
        required_chars.append(secrets.choice(lower))
    if use_upper:
        pools.append(upper)
        required_chars.append(secrets.choice(upper))
    if use_digits:
        pools.append(digits)
        required_chars.append(secrets.choice(digits))
    if use_symbols:
        pools.append(symbols)
        required_chars.append(secrets.choice(symbols))

    if not pools:
        raise ValueError("At least one character type must be selected")

    all_chars = ''.join(pools)
    remaining_length = length - len(required_chars)

    if remaining_length < 0:
        # If length is too short, just use required chars truncated
        password = ''.join(required_chars[:length])
    else:
        # Fill remaining with random choices from all pools
        remaining = [secrets.choice(all_chars) for _ in range(remaining_length)]
        password_chars = required_chars + remaining
        # Shuffle to avoid predictable pattern
        secrets.SystemRandom().shuffle(password_chars)
        password = ''.join(password_chars)

    return password


def suggest_passwords(count: int = 5, length: int = 16) -> List[str]:
    """Generate multiple password suggestions"""
    suggestions = []
    for i in range(count):
        # Vary the formula slightly for variety
        use_symbols = i % 2 == 0  # Alternate with/without symbols
        pwd = generate_password_formula(
            length=length,
            use_upper=True,
            use_lower=True,
            use_digits=True,
            use_symbols=use_symbols,
            exclude_ambiguous=True
        )
        suggestions.append(pwd)
    return suggestions


def print_suggestions(suggestions: List[str]):
    """Print password suggestions with their analysis"""
    print(f"\n{Color.BOLD}{'=' * 60}{Color.RESET}")
    print(f"{Color.BOLD}PASSWORD SUGGESTIONS{Color.RESET}")
    print(f"{Color.BOLD}{'=' * 60}{Color.RESET}")
    print(f"{Color.DIM}Each suggestion uses the formula: random selection from "
          f"selected character pools with guaranteed inclusion.{Color.RESET}\n")

    for i, pwd in enumerate(suggestions, 1):
        analysis = analyze_password(pwd)
        strength = analysis['strength']
        entropy = analysis['entropy']

        # Show first/last 3 chars for verification
        preview = pwd[:3] + '...' + pwd[-3:] if len(pwd) > 6 else pwd

        print(f"{Color.CYAN}{i}.{Color.RESET} {Color.BOLD}{pwd}{Color.RESET}")
        print(f"   Preview: {Color.DIM}{preview}{Color.RESET} | "
              f"Entropy: {entropy:.1f} bits | "
              f"Strength: {strength.color}{strength.label}{Color.RESET}")

        # Show crack time for best offline scenario
        offline_time = estimate_crack_time(entropy, 1_000_000_000)
        print(f"   Offline GPU (1B/s): {format_time(offline_time)}")
        print()


def interactive_mode():
    """Run interactive password checker"""
    print(f"{Color.BOLD}{Color.CYAN}")
    print("╔══════════════════════════════════════════════════════════╗")
    print("║         PASSWORD STRENGTH CHECKER & GENERATOR            ║")
    print("╚══════════════════════════════════════════════════════════╝")
    print(f"{Color.RESET}")

    while True:
        print(f"\n{Color.BOLD}Options:{Color.RESET}")
        print("  1. Check password strength")
        print("  2. Generate strong password suggestions")
        print("  3. Custom password formula")
        print("  4. Exit")

        choice = input(f"\n{Color.CYAN}Select option (1-4): {Color.RESET}").strip()

        if choice == '1':
            # Check password
            pwd = input(f"{Color.CYAN}Enter password to analyze: {Color.RESET}")
            if pwd:
                analysis = analyze_password(pwd)
                print_analysis(analysis)
            else:
                print(f"{Color.RED}No password entered.{Color.RESET}")

        elif choice == '2':
            # Generate suggestions
            try:
                count = int(input(f"{Color.CYAN}Number of suggestions (default 5): {Color.RESET}") or "5")
                length = int(input(f"{Color.CYAN}Password length (default 16): {Color.RESET}") or "16")
                count = max(1, min(count, 20))
                length = max(8, min(length, 128))
            except ValueError:
                count, length = 5, 16

            suggestions = suggest_passwords(count, length)
            print_suggestions(suggestions)

        elif choice == '3':
            # Custom formula
            print(f"\n{Color.BOLD}Custom Password Formula:{Color.RESET}")
            try:
                length = int(input(f"  Length (8-128, default 16): ") or "16")
                length = max(8, min(length, 128))
            except ValueError:
                length = 16

            use_upper = input(f"  Include uppercase? (Y/n): ").lower() != 'n'
            use_lower = input(f"  Include lowercase? (Y/n): ").lower() != 'n'
            use_digits = input(f"  Include digits? (Y/n): ").lower() != 'n'
            use_symbols = input(f"  Include symbols? (Y/n): ").lower() != 'n'
            exclude_ambiguous = input(f"  Exclude ambiguous chars (il1Lo0O)? (Y/n): ").lower() != 'n'

            if not any([use_upper, use_lower, use_digits, use_symbols]):
                print(f"{Color.RED}At least one character type must be selected!{Color.RESET}")
                continue

            pwd = generate_password_formula(
                length=length,
                use_upper=use_upper,
                use_lower=use_lower,
                use_digits=use_digits,
                use_symbols=use_symbols,
                exclude_ambiguous=exclude_ambiguous
            )

            print(f"\n{Color.GREEN}Generated: {Color.BOLD}{pwd}{Color.RESET}")
            analysis = analyze_password(pwd)
            print_analysis(analysis)

        elif choice == '4':
            print(f"\n{Color.GREEN}Stay secure!{Color.RESET}")
            break

        else:
            print(f"{Color.RED}Invalid option. Please select 1-4.{Color.RESET}")


def main():
    """Main entry point"""
    import argparse

    parser = argparse.ArgumentParser(
        description='Password Strength Checker & Generator',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
Examples:
  %(prog)s                    # Interactive mode
  %(prog)s -c "MyP@ssw0rd"    # Check specific password
  %(prog)s -g 3 -l 20         # Generate 3 passwords of length 20
  %(prog)s --formula          # Custom formula generator
        """
    )

    parser.add_argument('-c', '--check', metavar='PASSWORD',
                        help='Check strength of a specific password')
    parser.add_argument('-g', '--generate', type=int, default=0,
                        help='Generate N password suggestions')
    parser.add_argument('-l', '--length', type=int, default=16,
                        help='Password length for generation (default: 16)')
    parser.add_argument('--formula', action='store_true',
                        help='Use custom formula for generation')
    parser.add_argument('--no-upper', action='store_true',
                        help='Exclude uppercase')
    parser.add_argument('--no-lower', action='store_true',
                        help='Exclude lowercase')
    parser.add_argument('--no-digits', action='store_true',
                        help='Exclude digits')
    parser.add_argument('--no-symbols', action='store_true',
                        help='Exclude symbols')
    parser.add_argument('--allow-ambiguous', action='store_true',
                        help='Allow ambiguous characters (il1Lo0O)')

    args = parser.parse_args()

    # If no args provided, run interactive mode
    if len(sys.argv) == 1:
        interactive_mode()
        return

    # Check specific password
    if args.check:
        analysis = analyze_password(args.check)
        print_analysis(analysis)

    # Generate passwords
    if args.generate > 0:
        if args.formula:
            pwd = generate_password_formula(
                length=args.length,
                use_upper=not args.no_upper,
                use_lower=not args.no_lower,
                use_digits=not args.no_digits,
                use_symbols=not args.no_symbols,
                exclude_ambiguous=not args.allow_ambiguous
            )
            print(f"{Color.GREEN}Generated: {Color.BOLD}{pwd}{Color.RESET}")
            analysis = analyze_password(pwd)
            print_analysis(analysis)
        else:
            suggestions = suggest_passwords(args.generate, args.length)
            print_suggestions(suggestions)


if __name__ == '__main__':
    main()