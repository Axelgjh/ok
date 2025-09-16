import hashlib
import base58
import time
from itertools import product

# Use only 0-9 and a-z
chars = '0123456789abcdefghijklmnopqrstuvwxyz'

def calculate_checksum(data: bytes) -> bytes:
    """Return first 4 bytes of double SHA256 hash."""
    hash1 = hashlib.sha256(data).digest()
    hash2 = hashlib.sha256(hash1).digest()
    return hash2[:4]

def validate_wif(candidate_wif: str) -> bool:
    """Return True if WIF checksum is valid."""
    try:
        decoded = base58.b58decode(candidate_wif)
        version_byte = decoded[:1]
        private_key = decoded[1:-4]
        checksum = decoded[-4:]
        return checksum == calculate_checksum(version_byte + private_key)
    except Exception:
        return False

def generate_valid_wif(wif_template: str, output_file='found.txt'):
    """Brute-force missing WIF characters using 0-9 + a-z."""
    print("🔑 CRYPTOGRAPHYTUBE - Alphanumeric Test Version")

    missing_positions = [i for i, c in enumerate(wif_template) if c == '*']
    if not missing_positions:
        print("Error: No '*' found in the WIF template.")
        return

    fixed_template = list(wif_template)
    total_combinations = len(chars) ** len(missing_positions)
    print(f"Total combinations: {total_combinations}")

    attempts = 0
    found_count = 0
    start_time = time.time()

    # Iterate over all possible combinations
    for combination in product(chars, repeat=len(missing_positions)):
        for idx, char in zip(missing_positions, combination):
            fixed_template[idx] = char
        candidate_wif = ''.join(fixed_template)
        attempts += 1

        if validate_wif(candidate_wif):
            found_count += 1
            with open(output_file, 'a') as f:
                f.write(candidate_wif + '\n')
            print(f"✅ Valid WIF found ({found_count}): {candidate_wif}")

        # Print progress every 100k attempts
        if attempts % 100_000 == 0 or attempts == 1:
            elapsed = time.time() - start_time
            speed = attempts / elapsed
            print(f"⏱ Attempts: {attempts}/{total_combinations} | Speed: {speed:.2f} keys/sec | Found: {found_count}")

    elapsed = time.time() - start_time
    print(f"\n✅ Finished. Total attempts: {attempts}, Total valid WIFs: {found_count}, Time: {elapsed:.2f}s, Avg speed: {attempts/elapsed:.2f} keys/sec")

def main():
    print("CRYPTOGRAPHYTUBE - WIF Recovery Tool (Alphanumeric Test Version)")
    wif_template = input("Enter WIF template with '*' for missing characters: ").strip()
    if not wif_template:
        print("Error: WIF template cannot be empty.")
        return
    generate_valid_wif(wif_template)

if __name__ == "__main__":
    main()
