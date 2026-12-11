# References

Standards and government guidance on post-quantum cryptography from US
and UK bodies, and what each one covers. Checked against the
publishers' pages on 2026-12-05, except where marked.

## NIST (US)

Standards implemented here:

* [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final), SHA-3
  Standard: Permutation-Based Hash and Extendable-Output Functions,
  August 2015. Specifies SHA3-224/256/384/512, SHAKE128 and SHAKE256.
  Erratum: appendix B, algorithm 10, step 1 should read `0 <= i < 2m`.
* [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final),
  Module-Lattice-Based Digital Signature Standard, 13 August 2024.
  Specifies ML-DSA key generation, signing and verification for
  ML-DSA-44, -65 and -87. The page carries an errata spreadsheet; a
  planning note of 2026-07-31 says the listed issues will be corrected
  in a future update.

Other standards:

* [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final),
  Module-Lattice-Based Key-Encapsulation Mechanism Standard, 13 August
  2024. Specifies ML-KEM-512, -768 and -1024.
* [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final), Stateless
  Hash-Based Digital Signature Standard, 13 August 2024. Specifies
  SLH-DSA, based on SPHINCS+.
* [SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final),
  Recommendation for Stateful Hash-Based Signature Schemes, October
  2020. Approves LMS and XMSS and their multi-tree variants.
* [SP 800-185](https://csrc.nist.gov/pubs/sp/800/185/final), SHA-3
  Derived Functions, December 2016. Defines cSHAKE, KMAC, TupleHash and
  ParallelHash. A revision 1 draft was published on 2026-10-08.
* [SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final),
  Recommendations for Key-Encapsulation Mechanisms, September 2025.
* FN-DSA (from Falcon, to be FIPS 206) is not published. HQC was
  selected as a further KEM on 11 March 2025
  ([IR 8545](https://csrc.nist.gov/pubs/ir/8545/final)); its standard
  is in development.

Transition:

* [IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), Transition to
  Post-Quantum Cryptography Standards, final, 27 October 2026.
  Quantum-vulnerable public-key cryptography (RSA, ECDSA, EdDSA,
  finite-field and elliptic-curve DH and MQV) is deprecated after 2030
  and disallowed under NIST standards after 2035. The 2024 draft
  deprecated only the 112-bit strength after 2030; the final applies it
  to all strengths. It names ML-KEM-768 as the default ML-KEM parameter
  set, and allows hybrid key establishment in FIPS 140 validation when
  at least one input comes from an approved scheme.

Test data:

* [ACVP-Server](https://github.com/usnistgov/ACVP-Server). The source
  of the ML-DSA vectors in `vectors/`. Its `gen-val/json-files` are
  samples produced by the server's integration tests. Distributed under
  the NIST software notice: not subject to US copyright, provided as
  is, with NIST to be acknowledged and changes noted.
* [ACVP ML-DSA specification](https://pages.nist.gov/ACVP/draft-celi-acvp-ml-dsa.html).
  Tables 1 and 2 are known answers for the rejection cases of signing,
  the source of `vectors/mldsa-rejection.txt`.
* [Wycheproof](https://github.com/C2SP/wycheproof). Test vectors for
  known weaknesses and edge cases of cryptographic algorithms, started
  at Google and now kept by the C2SP project. The source of the
  `vectors/wycheproof-` files. Apache License 2.0.

## White House and OMB (US)

* [NSM-10](https://bidenwhitehouse.archives.gov/briefing-room/statements-releases/2022/05/04/national-security-memorandum-on-promoting-united-states-leadership-in-quantum-computing-while-mitigating-risks-to-vulnerable-cryptographic-systems/),
  4 May 2022. Sets the goal of mitigating as much of the quantum risk
  as is feasible by 2035.
* [OMB M-23-02](https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf),
  Migrating to Post-Quantum Cryptography, 18 November 2022. Directs
  federal agencies on complying with NSM-10.
* [Executive Order 14412](https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/),
  Securing the Nation Against Advanced Cryptographic Attacks, 22 June
  2026. Federal high value assets and high impact systems, other than
  national security systems, move to post-quantum key establishment by
  31 December 2030 and post-quantum signatures by 31 December 2031.
* [OMB M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf),
  Execution of the Migration to Post-Quantum Cryptography, 24 June
  2026. Implements EO 14412. Leaves the choice of hybrid schemes to
  agencies.

## CISA, NSA and NIST (US)

* [Quantum-Readiness: Migration to Post-Quantum Cryptography](https://www.cisa.gov/resources-tools/resources/quantum-readiness-migration-post-quantum-cryptography),
  21 August 2023. Recommends a migration roadmap, a cryptographic
  inventory, and supply-chain and vendor assessment.

## NSA (US)

Not checked at source: NSA's servers refuse automated requests. Read
the documents before relying on anything below.

* [Commercial National Security Algorithm Suite 2.0](https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF),
  first published September 2022, current file dated 30 May 2025. The
  algorithm suite for US national security systems. Requires
  ML-KEM-1024 and ML-DSA-87 at all classification levels, and gives
  per-product-class dates for preferring and then requiring them.
* [CNSA 2.0 FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF).

## NCSC (UK)

* [Next steps in preparing for post-quantum cryptography](https://www.ncsc.gov.uk/whitepaper/next-steps-preparing-for-post-quantum-cryptography),
  white paper, November 2023, version 2.0 of 14 August 2024. Recommends
  ML-KEM-768 and ML-DSA-65 for most use cases, and SLH-DSA, LMS or XMSS
  for firmware and software signing, the last two only where state can
  be managed reliably. Hybrid schemes are acceptable as an interim
  measure where interoperability or protocol constraints call for them.
* [Timelines for migration to post-quantum cryptography](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines),
  guidance, 20 March 2025. By 2028, finish discovery and have an
  initial migration plan. By 2031, finish the highest-priority
  migrations. By 2035, finish migration.
* [Quantum security technologies](https://www.ncsc.gov.uk/whitepaper/quantum-security-technologies),
  white paper, 24 March 2020, and
  [Quantum networking technologies](https://www.ncsc.gov.uk/whitepaper/quantum-networking-technologies),
  white paper, 5 August 2025. NCSC does not support quantum key
  distribution for government or military use and advises against
  relying on it alone elsewhere.

## Other UK bodies

No UK regulator has final PQC requirements as of the date above.

* DSIT, [Perspectives on the plan for PQC transition](https://www.gov.uk/government/publications/perspectives-on-the-plan-for-pqc-transition),
  27 November 2025. Commissioned research on readiness in critical
  national infrastructure sectors. States that it is not government
  policy.
* FCA and PRA, [Cyber risk and resilience management](https://www.fca.org.uk/publication/guidance-consultation/gc26-9.pdf)
  (GC26/9, CP17/26), consultation, 19 November 2026. Proposes that
  firms' cryptographic controls be guided by PQC standards.

## IETF

Encodings and protocol use, for when keys and signatures leave this
library. Each is at `https://www.rfc-editor.org/info/rfcNNNN`.

| RFC | Subject |
| --- | --- |
| 9881 | ML-DSA algorithm identifiers for X.509 |
| 9882 | ML-DSA in CMS |
| 9935 | ML-KEM algorithm identifiers for X.509 |
| 9936 | ML-KEM in CMS |
| 9909 | SLH-DSA algorithm identifiers for X.509 |
| 9814 | SLH-DSA in CMS |
| 10024 | Hybrid key agreement for TLS 1.3 (X25519MLKEM768 and others) |
