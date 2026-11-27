import oqs
import time
import statistics
import psutil
import os
import secrets
import math
import gc 
from cryptography.hazmat.primitives.asymmetric import x25519, ed25519

def get_memory_usage():
    return psutil.Process(os.getpid()).memory_info().rss / 1024  # KB

def run_single_bench(label, alg, mode, pk_s, pl_s):
    # --- WARM-UP: Pre-allocate internal liboqs structures ---
    with (oqs.KeyEncapsulation(alg) if "KEM" in mode else oqs.Signature(alg)) as warmup:
        for _ in range(10):
            pk = warmup.generate_keypair()
            if "KEM" in mode:
                ct, ss = warmup.encap_secret(pk)
                _ = warmup.decap_secret(ct)
            else:
                sig = warmup.sign(b"data")
                _ = warmup.verify(b"data", sig, pk)
    gc.collect()

    NUM_TRIALS = 10
    ITERATIONS = 1000
    all_lats = []
    mem_samples = []

    print(f"Benchmarking {label} in isolation...")
    
    with (oqs.KeyEncapsulation(alg) if "KEM" in mode else oqs.Signature(alg)) as obj:
        for t in range(NUM_TRIALS):
            m_start = get_memory_usage()
            for _ in range(ITERATIONS):
                start = time.perf_counter()
                
                if "KEM" in mode:
                    _ = x25519.X25519PrivateKey.generate() 
                    pk = obj.generate_keypair()
                    ct, ss = obj.encap_secret(pk)
                    _ = obj.decap_secret(ct)
                    
                    if mode == "KEM-SCA":
                        mask = secrets.token_bytes(len(ss))
                        _ = bytes(a ^ b for a, b in zip(ss, mask))
                    elif mode == "KEM-SPLIT":
                        sh1 = secrets.token_bytes(len(ss))
                        sh2 = bytes(a ^ b for a, b in zip(ss, sh1))
                        _ = bytes(a ^ b for a, b in zip(sh1, sh2))
                else: 
                    priv = ed25519.Ed25519PrivateKey.generate()
                    sig_c = priv.sign(b"data")
                    priv.public_key().verify(sig_c, b"data")
                    pk = obj.generate_keypair()
                    sig = obj.sign(b"data")
                    _ = obj.verify(b"data", sig, pk)
                    
                all_lats.append((time.perf_counter() - start) * 1000)
            mem_samples.append(get_memory_usage() - m_start)

    # --- CALCULATIONS ---
    med = statistics.median(all_lats)
    mean = statistics.mean(all_lats)
    std = statistics.stdev(all_lats)
    # Calculate 95% Confidence Interval: 1.96 * (std / sqrt(n))
    ci95 = 1.96 * (std / math.sqrt(len(all_lats)))
    capacity = 1000 / med
    ram_peak = max(mem_samples)

    # --- FINAL OUTPUT TABLE ---
    print("\n" + "="*165)
    header = f"{'Tier Row':<12} | {'Algorithm':<15} | {'Med(ms)':<8} | {'Mean(ms)':<8} | {'StdDev':<8} | {'95% CI':<8} | {'Cap(Ops/s)':<10} | {'PK(B)':<6} | {'PL(B)':<6} | {'RAM(KB)'}"
    print(header)
    print("-" * 165)
    print(f"{label:<12} | {alg:<15} | {med:<8.3f} | {mean:<8.3f} | {std:<8.3f} | ±{ci95:<7.3f} | {capacity:<10.1f} | {pk_s:<6} | {pl_s:<6} | {ram_peak:.1f}")
    print("="*165)

if __name__ == "__main__":
    # Change ONLY this line for each of your 10 files:
    run_single_bench("Tier-3 (S)", "ML-KEM-1024", "KEM-SPLIT", 1600, 1600)