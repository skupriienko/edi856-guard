"""Quickstart example for edi856-guard."""

from edi856_guard import compute_gs1_check_digit, verify_gs1_check_digit


def main() -> None:
    body17 = "00012345600000001"
    check = compute_gs1_check_digit(body17)
    sscc18 = body17 + str(check)
    print(f"SSCC-18: {sscc18} | Valid: {verify_gs1_check_digit(sscc18)}")


if __name__ == "__main__":
    main()
