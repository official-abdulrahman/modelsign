"""Turn a Result into text a person can read."""

GREEN, RED, RESET = "\033[32m", "\033[31m", "\033[0m"


def format_report(result, color=False):
    """Each check on its own line, then the answer."""
    def paint(text, good):
        return f"{GREEN if good else RED}{text}{RESET}" if color else text

    lines = [
        f"  {paint('PASS' if c.passed else 'FAIL', c.passed)}  {c.name:<12} {c.detail}"
        for c in result.checks
    ]
    answer = "ACCEPT" if result.accepted else "REJECT"
    lines.append(f"{paint(answer, result.accepted)}: {result.reason}")

    passed = {c.name: c.passed for c in result.checks}
    if passed.get("signature") is False and passed.get("fingerprint"):
        lines.append("  The fingerprint matches, so a checksum alone would have passed this file.")
    return "\n".join(lines)
