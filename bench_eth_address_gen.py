import argparse
import os
import sys
import threading
import multiprocessing as mp
import time
from typing import Callable, List


def _load_backends():
    try:
        from coincurve import PrivateKey, PublicKey  # type: ignore
    except Exception as exc:  # pragma: no cover - best-effort fallback
        print("Error: coincurve is required for high-performance secp256k1 operations.", file=sys.stderr)
        print(f"Import failure details: {exc}", file=sys.stderr)
        print("Install dependencies with: pip install -r requirements.txt", file=sys.stderr)
        sys.exit(1)

    try:
        # eth_hash.auto picks the fastest available keccak backend (e.g. pysha3)
        from eth_hash.auto import keccak  # type: ignore
    except Exception as exc:  # pragma: no cover
        print("Error: eth-hash[pysha3] is required for Keccak-256.", file=sys.stderr)
        print(f"Import failure details: {exc}", file=sys.stderr)
        print("Install dependencies with: pip install -r requirements.txt", file=sys.stderr)
        sys.exit(1)

    return PrivateKey, PublicKey, keccak


def _worker(duration_seconds: float, done_time: float, counter_list: List[int], index: int,
            private_key_cls, public_key_cls, keccak_fn: Callable[[bytes], bytes]) -> None:
    # Local bindings for speed
    urandom = os.urandom
    PrivateKey = private_key_cls  # kept for potential future use
    PublicKey = public_key_cls
    keccak = keccak_fn

    count = 0
    while time.perf_counter() < done_time:
        sk = urandom(32)
        # Derive uncompressed public key (0x04 + X(32) + Y(32)) using faster API
        pubkey_uncompressed = PublicKey.from_valid_secret(sk).format(compressed=False)
        # Ethereum address = last 20 bytes of Keccak-256(uncompressed_pubkey_without_prefix)
        address_bytes = keccak(pubkey_uncompressed[1:])[-20:]
        # No storage/printing for performance testing
        count += 1

    counter_list[index] = count


def _process_worker(start_time: float, end_time: float, duration_seconds: float, q: "mp.Queue[int]") -> None:
    # Import backends in child to avoid pickling issues
    PrivateKey, PublicKey, keccak = _load_backends()

    urandom = os.urandom

    # Align start across processes
    while time.perf_counter() < start_time:
        pass

    count = 0
    while time.perf_counter() < end_time:
        sk = urandom(32)
        pubkey_uncompressed = PublicKey.from_valid_secret(sk).format(compressed=False)
        _ = keccak(pubkey_uncompressed[1:])[-20:]
        count += 1

    q.put(count)


def run_benchmark_threads(duration_seconds: float, num_threads: int) -> None:
    PrivateKey, PublicKey, keccak = _load_backends()

    # Cap threads to at least 1
    if num_threads <= 0:
        num_threads = 1

    counters = [0 for _ in range(num_threads)]
    threads: List[threading.Thread] = []

    # Sync start across threads
    start_time = time.perf_counter() + 0.05  # small delay so all threads start together
    end_time = start_time + duration_seconds

    for i in range(num_threads):
        t = threading.Thread(
            target=_worker,
            args=(duration_seconds, end_time, counters, i, PrivateKey, PublicKey, keccak),
            daemon=True,
        )
        threads.append(t)

    # Start timing precisely at start_time
    for t in threads:
        t.start()

    # Busy-wait until actual start to align
    while time.perf_counter() < start_time:
        pass

    for t in threads:
        t.join()

    actual_duration = duration_seconds  # accurate enough due to synchronized end
    total = sum(counters)
    rate = total / actual_duration if actual_duration > 0 else float('nan')

    print(f"Mode: thread")
    print(f"Workers: {num_threads}")
    print(f"Duration: {actual_duration:.3f} s")
    print(f"Total addresses: {total}")
    print(f"Rate: {rate:,.0f} addr/s")


def run_benchmark_processes(duration_seconds: float, num_procs: int) -> None:
    if num_procs <= 0:
        num_procs = 1

    # Preload in parent to validate dependencies early (children will import again)
    _load_backends()

    q: mp.Queue = mp.Queue()
    start_time = time.perf_counter() + 0.1
    end_time = start_time + duration_seconds

    procs: List[mp.Process] = []
    for _ in range(num_procs):
        p = mp.Process(target=_process_worker, args=(start_time, end_time, duration_seconds, q), daemon=True)
        procs.append(p)

    for p in procs:
        p.start()

    for p in procs:
        p.join()

    total = 0
    while not q.empty():
        try:
            total += q.get_nowait()
        except Exception:
            break

    actual_duration = duration_seconds
    rate = total / actual_duration if actual_duration > 0 else float('nan')

    print(f"Mode: process")
    print(f"Workers: {num_procs}")
    print(f"Duration: {actual_duration:.3f} s")
    print(f"Total addresses: {total}")
    print(f"Rate: {rate:,.0f} addr/s")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Benchmark: fastest private-key → Ethereum address generation (no storage)",
    )
    parser.add_argument(
        "--duration-seconds",
        type=float,
        default=5.0,
        help="Benchmark duration in seconds (default: 5.0)",
    )
    parser.add_argument(
        "--mode",
        choices=["thread", "process"],
        default="thread",
        help="Parallelism mode: thread or process (default: thread)",
    )
    parser.add_argument(
        "--workers",
        "--threads",
        dest="workers",
        type=int,
        default=max(1, (os.cpu_count() or 1)),
        help="Number of workers (threads or processes) to use (default: CPU count)",
    )
    args = parser.parse_args()

    # macOS uses 'spawn' by default which is safe here; ensure we don't accidentally use fork on other OSes
    try:
        mp.set_start_method("spawn", force=False)
    except RuntimeError:
        pass

    if args.mode == "process":
        run_benchmark_processes(duration_seconds=args.duration_seconds, num_procs=args.workers)
    else:
        run_benchmark_threads(duration_seconds=args.duration_seconds, num_threads=args.workers)


if __name__ == "__main__":
    main()


