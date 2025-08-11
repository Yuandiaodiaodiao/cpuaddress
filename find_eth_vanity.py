import argparse
import os
import sys
import time
import multiprocessing as mp
import queue
from typing import Tuple


def _load_backends():
    try:
        from coincurve import PublicKey  # type: ignore
    except Exception as exc:
        print("Error: coincurve is required.", file=sys.stderr)
        print(exc, file=sys.stderr)
        sys.exit(1)

    try:
        from eth_hash.auto import keccak  # type: ignore
    except Exception as exc:
        print("Error: eth-hash[pysha3] is required.", file=sys.stderr)
        print(exc, file=sys.stderr)
        sys.exit(1)

    return PublicKey, keccak


def _derive_address_bytes_from_secret(secret_key_bytes: bytes, PublicKey, keccak) -> bytes:
    pubkey_uncompressed = PublicKey.from_valid_secret(secret_key_bytes).format(compressed=False)
    return keccak(pubkey_uncompressed[1:])[-20:]


def _to_checksum_address(address_bytes: bytes) -> str:
    # EIP-55 checksum without bringing extra deps
    addr_hex = address_bytes.hex()
    from eth_hash.auto import keccak  # local import, already available
    hash_hex = keccak(addr_hex.encode()).hex()
    out_chars = []
    for ch, hh in zip(addr_hex, hash_hex):
        if ch.isalpha():
            out_chars.append(ch.upper() if int(hh, 16) >= 8 else ch.lower())
        else:
            out_chars.append(ch)
    return "0x" + "".join(out_chars)


class _BufferedCSPRNG:
    def __init__(self, chunk_size: int = 1 << 20):
        self._chunk_size = max(4096, chunk_size)
        self._buf = b""
        self._pos = 0

    def next32(self) -> bytes:
        if self._pos + 32 > len(self._buf):
            # Refill from OS CSPRNG in large chunk to reduce syscall overhead
            self._buf = os.urandom(self._chunk_size)
            self._pos = 0
        out = self._buf[self._pos:self._pos + 32]
        self._pos += 32
        return out


class _ChaCha20RNGPyCryptodome:
    def __init__(self, chunk_size: int = 4 << 20):
        from Crypto.Cipher import ChaCha20  # type: ignore
        self._cipher = ChaCha20.new(key=os.urandom(32), nonce=os.urandom(8))
        self._zero = b"\x00" * max(4096, chunk_size)
        self._buf = b""
        self._pos = 0

    def next32(self) -> bytes:
        if self._pos + 32 > len(self._buf):
            # Extend keystream
            self._buf = self._cipher.encrypt(self._zero)
            self._pos = 0
        out = self._buf[self._pos:self._pos + 32]
        self._pos += 32
        return out


class _ChaCha20RNGCryptography:
    def __init__(self, chunk_size: int = 4 << 20):
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # type: ignore
        from cryptography.hazmat.backends import default_backend  # type: ignore
        key = os.urandom(32)
        nonce = os.urandom(16)
        algorithm = algorithms.ChaCha20(key, nonce)
        cipher = Cipher(algorithm, mode=None, backend=default_backend())
        self._encryptor = cipher.encryptor()
        self._zero = b"\x00" * max(4096, chunk_size)
        self._buf = b""
        self._pos = 0

    def next32(self) -> bytes:
        if self._pos + 32 > len(self._buf):
            self._buf = self._encryptor.update(self._zero)
            self._pos = 0
        out = self._buf[self._pos:self._pos + 32]
        self._pos += 32
        return out


def _best_rng() -> object:
    # Prefer fast user-space CSPRNGs to minimize syscall overhead
    try:
        from Crypto.Cipher import ChaCha20  # noqa: F401
        return _ChaCha20RNGPyCryptodome()
    except Exception:
        pass
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher  # noqa: F401
        return _ChaCha20RNGCryptography()
    except Exception:
        pass
    return _BufferedCSPRNG()


def _compile_hex_prefix(pattern_hex: str) -> Tuple[bytes, int]:
    # Returns (full_bytes_prefix, half_nibble_or_-1)
    if pattern_hex.startswith("0x") or pattern_hex.startswith("0X"):
        pattern_hex = pattern_hex[2:]
    pattern_hex = pattern_hex.lower()
    nibbles = len(pattern_hex)
    full_bytes_len = nibbles // 2
    half = nibbles % 2
    full_hex = pattern_hex[:full_bytes_len * 2]
    full_bytes = bytes.fromhex(full_hex) if full_hex else b""
    if half:
        return full_bytes, int(pattern_hex[full_bytes_len * 2], 16)
    return full_bytes, -1


def _worker(
    pattern_hex: str,
    found_evt: "mp.Event",
    result_q: "mp.Queue[Tuple[str, str, str]]",
    metrics_q: "mp.Queue[int]",
    report_interval: int,
    check_interval: int,
    report_period_seconds: float,
) -> None:
    PublicKey, keccak = _load_backends()
    rng = _best_rng()

    # Compile efficient prefix check
    prefix_full_bytes, half_nibble = _compile_hex_prefix(pattern_hex)
    prefix_len = len(prefix_full_bytes)

    batch = 0
    checks_to_go = check_interval
    last_report_t = time.perf_counter()
    while True:
        sk = rng.next32()
        try:
            addr_bytes = _derive_address_bytes_from_secret(sk, PublicKey, keccak)
        except Exception:
            # extremely rare invalid secret; skip
            continue
        # Fast byte/nibble prefix check to avoid hex conversion
        if prefix_len:
            if addr_bytes[:prefix_len] != prefix_full_bytes:
                pass
            else:
                if half_nibble >= 0:
                    if (addr_bytes[prefix_len] >> 4) == half_nibble:
                        result_q.put((sk.hex(), "0x" + addr_bytes.hex(), _to_checksum_address(addr_bytes)))
                        found_evt.set()
                        break
                else:
                    result_q.put((sk.hex(), "0x" + addr_bytes.hex(), _to_checksum_address(addr_bytes)))
                    found_evt.set()
                    break
        else:
            if half_nibble >= 0:
                if (addr_bytes[0] >> 4) == half_nibble:
                    result_q.put((sk.hex(), "0x" + addr_bytes.hex(), _to_checksum_address(addr_bytes)))
                    found_evt.set()
                    break
            else:
                result_q.put((sk.hex(), "0x" + addr_bytes.hex(), _to_checksum_address(addr_bytes)))
                found_evt.set()
                break
            # Put private key hex and address (checksum) for convenience
        batch += 1
        now = time.perf_counter()
        if batch >= report_interval or (now - last_report_t) >= report_period_seconds:
            try:
                metrics_q.put_nowait(batch)
            except Exception:
                pass
            batch = 0
            last_report_t = now
        checks_to_go -= 1
        if checks_to_go <= 0:
            if found_evt.is_set():
                break
            checks_to_go = check_interval

    # flush remaining attempts if any
    if batch:
        try:
            metrics_q.put_nowait(batch)
        except Exception:
            pass


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Find an Ethereum address whose hex starts with the given prefix (vanity)",
    )
    parser.add_argument(
        "--pattern",
        type=str,
        default="888888",
        help="Hex prefix (without 0x) that the address should start with (default: 888888)",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=20,
        help="Number of processes to run in parallel (default: 20)",
    )
    parser.add_argument(
        "--metrics-interval",
        type=int,
        default=16384,
        help="Worker attempts per metrics report (default: 16384)",
    )
    parser.add_argument(
        "--metrics-period-seconds",
        type=float,
        default=0.25,
        help="Max seconds between worker metrics reports (default: 0.25)",
    )
    parser.add_argument(
        "--check-interval",
        type=int,
        default=16384,
        help="Iterations between checking the stop event (default: 16384). Larger reduces IPC overhead.",
    )
    parser.add_argument(
        "--start-method",
        choices=["spawn", "fork"],
        default="spawn",
        help="Multiprocessing start method (default: spawn). On macOS, fork may be faster.",
    )
    args = parser.parse_args()

    try:
        mp.set_start_method(args.start_method, force=False)
    except RuntimeError:
        pass

    if args.workers <= 0:
        args.workers = 1

    # Validate pattern is hex
    pat = args.pattern[2:] if args.pattern.lower().startswith("0x") else args.pattern
    try:
        _ = bytes.fromhex(pat)
    except ValueError:
        print("Error: pattern must be a hex string (optionally prefixed with 0x)", file=sys.stderr)
        sys.exit(2)

    found_evt = mp.Event()
    result_q: mp.Queue = mp.Queue()
    metrics_q: mp.Queue = mp.Queue()

    report_interval = int(max(1, args.metrics_interval))
    check_interval = int(max(1, args.check_interval))
    report_period_seconds = float(max(0.01, args.metrics_period_seconds))
    procs = [
        mp.Process(
            target=_worker,
            args=(args.pattern, found_evt, result_q, metrics_q, report_interval, check_interval, report_period_seconds),
            daemon=True,
        )
        for _ in range(args.workers)
    ]

    t0 = time.perf_counter()
    for p in procs:
        p.start()

    # Event loop: aggregate metrics and print per-second rate; also watch for result
    total_attempts = 0
    last_print_t = t0
    last_total = 0
    priv_hex: str = ""
    addr_hex: str = ""
    addr_checksum: str = ""

    while True:
        # Try to get result with small timeout
        try:
            priv_hex, addr_hex, addr_checksum = result_q.get(timeout=0.2)
            found_evt.set()
            break
        except queue.Empty:
            pass
        except Exception:
            pass

        # Drain metrics queue quickly
        drained = 0
        while True:
            try:
                drained += metrics_q.get_nowait()
            except queue.Empty:
                break
            except Exception:
                break
        if drained:
            total_attempts += drained

        now = time.perf_counter()
        if now - last_print_t >= 1.0:
            sec_rate = total_attempts - last_total
            elapsed_s = int(now - t0)
            print(f"t={elapsed_s}s rate={sec_rate:,.0f} addr/s total={total_attempts:,}")
            last_total = total_attempts
            last_print_t = now

    for p in procs:
        p.join()

    elapsed = time.perf_counter() - t0
    print(f"Workers: {args.workers}")
    print(f"Pattern: {args.pattern}")
    print(f"Elapsed: {elapsed:.3f} s")
    print(f"PrivateKey (hex): {priv_hex}")
    print(f"Address: {addr_hex}")
    print(f"ChecksumAddress: {addr_checksum}")


if __name__ == "__main__":
    main()


