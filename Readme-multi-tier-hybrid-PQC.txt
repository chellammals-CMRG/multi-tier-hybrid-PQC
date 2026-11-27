Multi-tier hybrid PQC framework – benchmark scripts

Python scripts used to measure the five tiers of the proposed traditional–PQC hybrid framework described in the paper "The proposed multi-tier Post-Quantum Cryptography framework for secure communication".

Tiers
Tier	Algorithms	Script(s)
Tier 1	X25519 + ML-KEM-512	tier1-n.py; tier1-p.py (with KEM-SPLIT)
Tier 2	X25519 + ML-KEM-768	tier2-n.py; tier2-p.py, tier2-p-split.py
Tier 3	X25519 + ML-KEM-1024	tier3-n.py; tier3-p.py (with KEM-SPLIT)
Tier 4	Ed25519 + ML-DSA-44	tier4-n.py
Tier 5	Ed25519 + ML-DSA-87	tier5-n.py
What each script measures
Tiers 1–3: each iteration times X25519 key generation, followed by ML-KEM key generation, encapsulation and decapsulation.
Tiers 4–5: each iteration times Ed25519 key generation, signing and verification, followed by ML-DSA key generation, signing and verification.

Each script runs 10 warm-up iterations, then 10 trials of 1,000 iterations (10,000 measurements), and prints the median, mean, standard deviation, 95% confidence interval, ops/sec (1000 / median latency in ms) and the increase in memory of the Python process.

Requirements
Python 3.12
liboqs-python
cryptography
psutil
How to run
python tier1-n.py
Test environment

Intel Core i5-10210U, 8 GB RAM, Windows 11.