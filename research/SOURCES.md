# Source register

Initial register assembled 2026-12-05. Primary-source links are starting points; before a reproducibility run, record exact document revision or Git SHA, retrieval date, file hash and license. No source has been fully proof-audited by this project. Entries marked discovery must be checked before relying on them.

| ID | Source | Role |
|---|---|---|
| S01 | [BIP 360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) | Candidate output commitment; does not alone secure keys revealed at spend |
| S02 | [BIP 361](https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki) | Migration proposal; policy and recovery require separate analysis |
| S03 | [Kudinov & Nick, Hash-based Signature Schemes for Bitcoin, ePrint 2025/2203](https://eprint.iacr.org/2025/2203) | Primary hash-based research, preprint; reproduce parameter scripts |
| S04 | [SHRINCS first draft discussion](https://groups.google.com/g/bitcoindev/c/HbVboXIFiG8) | Candidate semi-stateful specification |
| S05 | [OP_CHECKSHRINCS](https://blog.blockstream.com/op_checkshrincs-a-hash-based-signature-opcode-for-post-quantum-bitcoin) | Integration proposal, not activated consensus |
| S06 | [Bitcoin Optech quantum resistance](https://bitcoinops.org/en/topics/quantum-resistance/) | Literature discovery and status tracking |
| S07 | [Optech 2026-12-04](https://bitcoinops.org/en/newsletters/2026/12/04/) | SHRINCS security and stack-limit discussions |
| S08 | [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) | SLH-DSA reference standard, not an institutional trust assumption |
| S09 | [SPHINCS+ project](https://sphincs.org/) | Academic construction and reference code; discovery |
| S10 | [Keccak team](https://keccak.team/) | Alternative hash construction; discovery |
| S11 | [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | ML-DSA comparison; discovery |
| S12 | [Bitcoin Core](https://github.com/bitcoin/bitcoin) | Upstream consensus implementation; pin exact release/commit |
| S13 | [BIP 340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki), [341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki), [342](https://github.com/bitcoin/bips/blob/master/bip-0342.mediawiki), [141](https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki) | Baseline signatures, sighash, script and weight; discovery |
| S14 | [SafeCurves](https://safecurves.cr.yp.to/) | Parameter rigidity and historical curve comparisons; discovery |
| S15 | [Lean](https://lean-lang.org/) | Candidate proof assistant; discovery |
| S30 | [Hülsing & Kudinov, Recovering the tight security proof of SPHINCS+, ePrint 2022/346](https://eprint.iacr.org/2022/346) | SPHINCS+ EU-CMA bound (Thm 3) and generic quantum bounds per hash property; pinned in R02 |
| S31 | [NIST PQC call for proposals: submission requirements and evaluation criteria (Dec 2016)](https://csrc.nist.gov/CSRC/media/Projects/Post-Quantum-Cryptography/documents/call-for-proposals-final-dec-2016.pdf) | Security categories, MAXDEPTH, classical-query signing model; pinned in R02 |
| S32 | [Zalka, Grover's quantum searching algorithm is optimal, arXiv quant-ph/9711070](https://arxiv.org/abs/quant-ph/9711070) | Parallelization limit of quantum search; pinned in R02 |
| S33 | [Banegas & Bernstein, Low-communication parallel quantum multi-target preimage search, ePrint 2017/789](https://eprint.iacr.org/2017/789) | Multi-target and parallel preimage costs, classical and quantum; pinned in R02 |
| S34 | [Amy et al., Estimating the cost of generic quantum pre-image attacks on SHA-2 and SHA-3, ePrint 2016/992](https://eprint.iacr.org/2016/992) | Time-area cost model for Grover on SHA-256; pinned in R02 |
| S35 | [Roetteler, Naehrig, Svore & Lauter, Quantum resource estimates for computing elliptic curve discrete logarithms, arXiv 1706.06752](https://arxiv.org/abs/1706.06752) | Shor resource estimate for 256-bit prime-field curves; pinned in R02 |
| S36 | [NIST SP 800-230 ipd, Additional SLH-DSA Parameter Sets for Limited-Signature Use Cases](https://doi.org/10.6028/NIST.SP.800-230.ipd) | 2^24-signature-limit parameter sets (draft); pinned in R02 |

S01–S08 landing pages/discussions were checked during bootstrap and pinned in R01 (records below). S09–S15 remain starting references, not verified research findings. S30–S36 were added and pinned in R02 (second record table at the end of this file). No current exposure percentage or signature-size claim for moving experimental proposals is frozen here. Claims extracted from S01–S08 are tracked in the [claim register](CLAIMS.md).

## Pinned evidence records S01–S08 (R01)

Retrieved 2026-12-05 between about 19:00 and 19:30 UTC by an AI research agent (see "Retrieval method"). The S04(a) and S05 archive captures, and the S08 alternate capture in U5, were fetched and hashed at about 19:50 UTC the same day, during fix round 1 of PR #16. The live S05 page was re-downloaded nine times between 20:12 and 20:18 UTC during fix round 2 (see "Live S05 measurements"). SHA-256 values are of the exact bytes downloaded and were computed with GNU coreutils `sha256sum` 8.32. A pin records *what was read*, not that its content is correct. Artifacts are not committed to this repository (licenses differ; see each record).

| ID | Pinned artifact | Exact revision | SHA-256 of artifact (bytes) | License (as stated by source) | Archive / immutable URL |
|---|---|---|---|---|---|
| S01 | `bip-0360.mediawiki` in `bitcoin/bips` | repo commit `c597d68e983096f623817c9feb1692d46722eb89` (master, 2026-12-04T19:10:18Z); last commit touching file `5fd96e901f0e92c94ed22d6f8e38222384fede09` (2026-12-02); git blob `5192129f2d72514b86aabfe0da55fadcdb711fce`; header `Version: 0.12.1`, `Status: Draft` | `d010d3ec60bc04a049960b62939433a75301c57d88c9e77ecc9a48f4fd0cafcd` (36 994) | BSD-3-Clause (header `License:` field) | https://github.com/bitcoin/bips/blob/c597d68e983096f623817c9feb1692d46722eb89/bip-0360.mediawiki |
| S02 | `bip-0361.mediawiki` in `bitcoin/bips` | same repo commit `c597d68e…`; last commit touching file `da7cc678d522c7ff09d3d4e3b5de1a1ccc1e90c9` (2026-04-17); git blob `32d33588922651b2d2708a517e5655b1cdf729c0`; `Status: Draft`, `Type: Informational` | `9d2f8db497cb0aa7054b05d4da0a74668096a8bbd9ea28b8c02b607e08620b9b` (12 108) | BSD-3-Clause (header and Copyright section) | https://github.com/bitcoin/bips/blob/c597d68e983096f623817c9feb1692d46722eb89/bip-0361.mediawiki |
| S03 | ePrint 2025/2203 PDF | title page "Revision 2025-12-05"; landing page history: received 2025-12-05, approved 2025-12-08, no later revision listed | `3c58f81a6a0b7e8e040134be1a0013b3977edefdc889e1636d4dfe79cf0e225e` (2 058 979) | CC BY 4.0 (stated on ePrint landing page; no licence text inside the PDF) | https://web.archive.org/web/20260928065225id_/https://eprint.iacr.org/2025/2203.pdf |
| S04 | (a) bitcoindev thread "SHRINCS: an efficient hash-based signature scheme for Bitcoin (first draft)"; (b) the specification it announces, `SHRINCS.md` in `SHRINCS/shrincs-bip` | (a) 8 messages, first by conduition dated Aug 26, 2026, last by Mikhail Kudinov dated Nov 24, 2026 (Google Groups display, time zone not stated); (b) repo commit `a3bd21dcce6199f868603cff5607a0d38866f9f6` (main, 2026-12-05T18:18:04Z), git blob `224fea83c379dedcf7f2d4d02cfe15136f205027` | (a) **pinned:** Wayback `id_` capture `20261202231608` (2026-12-02 23:16:08 UTC). The archive serves the stored payload gzip-encoded. Its SHA-256 as downloaded without decoding is `6d5f63a865d70117a160e598d05fe74b420ed11c34b30b7fc1b15382ee7e7733` (198 093 bytes). After gunzip, the HTML has SHA-256 `366c02f9c358fe0437f713c6dcde729f957b8e74b0ad37cb643f922fc49f3db5` (1 341 669 bytes). The capture shows the same 8 messages and contains every passage cited by C16–C21. *Superseded:* the live-page hash `6e535a08f22efc46f679390619a95308679516ddd172fc3babf9f24d0cde4b77` (1 228 153 bytes) recorded on 2026-12-05 is dynamic HTML and does not reproduce (U3). (b) `e93c326721945228a80679ccf3ab2dbfb4765e909d1eef4def935eaaad5325c6` (169 335) | (a) none stated on the page (mailing-list post); (b) "CC0-1.0 or MIT" (header and Copyright section); GitHub API reports no repo-level licence file | (a) https://web.archive.org/web/20261202231608id_/https://groups.google.com/g/bitcoindev/c/HbVboXIFiG8 ; (b) https://github.com/SHRINCS/shrincs-bip/blob/a3bd21dcce6199f868603cff5607a0d38866f9f6/SHRINCS.md |
| S05 | Blockstream blog post "OP_CHECKSHRINCS: A Hash-Based Signature Opcode for Post-Quantum Bitcoin" (byline Jonas Nick, dated May 12, 2026) | no version identifier published. **Pinned:** Wayback `id_` capture `20260512150411` (2026-05-12 15:04:11 UTC, the publication day), the earliest of four captures | `3c4b771bdfaa19fb7b4798670acbd54f99267730ea42e44921f53ad6089c5fca` (99 535 bytes, served uncompressed). It contains every passage cited by C20–C26. *Not used as the pin:* the live-page hash `a7148e5b54e5b56753ca77af9e31b9b60c9b084e901f6481bd2697b3f7f8b4fd` (1 023 228 bytes) recorded on 2026-12-05 **does reproduce**, but only some of the time. The live page has no version identifier, and its bytes change between cache refreshes (see U4 and "Live S05 measurements"). | "Blockstream Corporation Inc. All rights reserved." (page footer; a script inserts the © year at view time); no open licence | https://web.archive.org/web/20260512150411id_/https://blog.blockstream.com/op_checkshrincs-a-hash-based-signature-opcode-for-post-quantum-bitcoin (four captures with four different digests exist, see U4) |
| S06 | Optech topic source `_topics/en/quantum-resistance.md` in `bitcoinops/bitcoinops.github.io` | repo commit `4ab88bb0f76bfbdfec2db37efbd6ca79aca4a752` (master, 2026-12-05T14:34:48Z); last commit touching file `54164d745cb3115908c174d5fd2ccce54779a3ad` (2026-12-04); git blob `8140755b4e2fc914b63146cfdd99d65446c51236` | `1873a3b6644693236a2c0c82523dcb34c836f3462892fc2717acccc16610eb0e` (14 189) | MIT (`LICENSE.txt` at the pinned commit, "Copyright (c) 2018 Bitcoin Optech contributors") | https://github.com/bitcoinops/bitcoinops.github.io/blob/4ab88bb0f76bfbdfec2db37efbd6ca79aca4a752/_topics/en/quantum-resistance.md |
| S07 | Optech Newsletter #434 source `_posts/en/newsletters/2026-12-04-newsletter.md`, same repo | same repo commit `4ab88bb0…`; last commit touching file `2bedc402c5b0e4e69cc3c39811f6cf3e5b932d98` (2026-12-04); git blob `83f6778ab9b7ab8bda9d1a65b3da41bdb5d1c202` | `20d4db58c7afbabf5848d6e9866f0a5ba3874f5c841dcc96d965c0ca71dd1cc9` (43 665) | MIT (same `LICENSE.txt`) | https://github.com/bitcoinops/bitcoinops.github.io/blob/4ab88bb0f76bfbdfec2db37efbd6ca79aca4a752/_posts/en/newsletters/2026-12-04-newsletter.md |
| S08 | `NIST.FIPS.205.pdf` (FIPS 205, "Stateless Hash-Based Digital Signature Standard") | published August 13, 2024, DOI 10.6028/NIST.FIPS.205; HTTP `Last-Modified: Mon, 12 Aug 2024 22:44:10 GMT`; landing page lists no errata, planning note or supersession | `8ef34228276f3386d23cb0da8c14592b8cfb0db3358016bba64df7a004f8d13d` (1 055 752) | **Unknown.** The extracted PDF text contains no copyright, licence or public-domain statement. The only hits for "licen…" and "free of charge" are the export-control clause ("be licensed by the Bureau of Industry and Security") and "available free of charge from" the DOI, and neither grants rights. See U6 | https://web.archive.org/web/20240813093956/https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf |

### Integrity cross-checks (observed)

- S01, S02, S04(b), S06, S07: `git hash-object` of each downloaded file equals the blob SHA returned by the GitHub contents API at the pinned commit, so the bytes are tied to the commit.
- S03: SHA-1 (base32) of the downloaded PDF is `IHWWGEOFFFN5MGPNNVMIRQ2MJ5RPW5YB`, equal to the digest of every Wayback capture of `eprint.iacr.org/2025/2203.pdf` from 2025-12-18 to 2026-09-28. The content has therefore been stable in the archive since 2025-12-18. The live origin could not be compared directly (U1).
- S08: SHA-1 (base32) of the downloaded PDF is `FRTDZRDBLDBAIEFLC5W5MPU33PT2J5LJ`, equal to the Wayback capture dated 2024-08-13 (publication day) and to captures in Dec 2026. Some captures in 2024 have a different digest, which turns out to be a truncated copy (U5).
- S04(a): SHA-1 (base32) of the gzip payload as downloaded is `IF3MOJXITA2B5WALYVU6UGWHCRTLZDTS`, equal to the CDX digest of the only capture (`20261202231608`). Two downloads on 2026-12-05 gave identical bytes.
- S05: SHA-1 (base32) of the capture is `PBRTTEOV4BTCXSYXQG4MK6KJSCBGOWJ3`, equal to the CDX digest of `20260512150411`. Two downloads on 2026-12-05 gave identical bytes.

### Retrieval method

Downloads used `curl 8.11.0` and `gh api` from a Windows workstation, with no credentials beyond a read-only GitHub CLI session. Reproduce with, for example:

```sh
C=c597d68e983096f623817c9feb1692d46722eb89
curl -sSfL -o bip-0360.mediawiki https://raw.githubusercontent.com/bitcoin/bips/$C/bip-0360.mediawiki
curl -sSfL -o bip-0361.mediawiki https://raw.githubusercontent.com/bitcoin/bips/$C/bip-0361.mediawiki
curl -sSfL -o eprint-2025-2203.pdf "https://web.archive.org/web/20260928065225id_/https://eprint.iacr.org/2025/2203.pdf"
curl -sSfL -o SHRINCS.md https://raw.githubusercontent.com/SHRINCS/shrincs-bip/a3bd21dcce6199f868603cff5607a0d38866f9f6/SHRINCS.md
O=4ab88bb0f76bfbdfec2db37efbd6ca79aca4a752
curl -sSfL -o optech-topic-quantum-resistance.md https://raw.githubusercontent.com/bitcoinops/bitcoinops.github.io/$O/_topics/en/quantum-resistance.md
curl -sSfL -o optech-2026-12-04-newsletter.md https://raw.githubusercontent.com/bitcoinops/bitcoinops.github.io/$O/_posts/en/newsletters/2026-12-04-newsletter.md
curl -sSfL -o NIST.FIPS.205.pdf https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf
sha256sum bip-0360.mediawiki bip-0361.mediawiki eprint-2025-2203.pdf SHRINCS.md \
  optech-topic-quantum-resistance.md optech-2026-12-04-newsletter.md NIST.FIPS.205.pdf
```

Re-downloading the live S04(a) thread did not reproduce its first hash (U3). The live S05 post sometimes returns the historical hash `a7148e5b…` and sometimes other bytes (see "Live S05 measurements" below). Fetch the pinned archive captures instead. The `id_` suffix returns the archived payload without the Wayback toolbar. Do **not** pass `--compressed`: the S04(a) hash is of the gzip bytes as served.

```sh
W=https://web.archive.org/web
curl -sSfL -o s04a.html.gz "$W/20261202231608id_/https://groups.google.com/g/bitcoindev/c/HbVboXIFiG8"
gzip -dc s04a.html.gz > s04a.html
curl -sSfL -o s05.html "$W/20260512150411id_/https://blog.blockstream.com/op_checkshrincs-a-hash-based-signature-opcode-for-post-quantum-bitcoin"
sha256sum s04a.html.gz s04a.html s05.html
# CDX digests to compare with SHA-1 (base32):
curl -sS "https://web.archive.org/cdx/search/cdx?url=groups.google.com/g/bitcoindev/c/HbVboXIFiG8&output=json&fl=timestamp,statuscode,digest"
curl -sS "https://web.archive.org/cdx/search/cdx?url=blog.blockstream.com/op_checkshrincs-a-hash-based-signature-opcode-for-post-quantum-bitcoin&output=json&fl=timestamp,statuscode,digest"
```

### Live S05 measurements (fix round 2, 2026-12-05)

These downloads check whether the live S05 page still gives the hash recorded at first. They do not change the pin. The command was `curl.exe -sSfL --connect-timeout 10 --max-time 20` on the direct URL, without `--compressed`. Output went to stdout or to a file, and the SHA-256 is of the exact bytes received (`sha256sum` 8.32 or `Get-FileHash`).

| UTC time of request | Bytes | SHA-256 | Note |
|---|---|---|---|
| 20:12:12, 20:12:14, 20:12:15 (stdout, Git Bash) | 1 023 228 | `ba4043937948bce79e2f31d5eb0e3b752834ab6caa5a018b0d5e529140ac635c` | 3 identical downloads |
| 20:12:32, 20:12:33 (`-o` file, PowerShell) | 1 023 228 | `ba4043937948bce79e2f31d5eb0e3b752834ab6caa5a018b0d5e529140ac635c` | cache `Age: 22` on a HEAD request |
| 20:13:57 | 1 023 228 | `ba4043937948bce79e2f31d5eb0e3b752834ab6caa5a018b0d5e529140ac635c` | |
| 20:15:09 | 1 023 282 | `811b34dd7125fc002c6f8a95fa89416fe31a0bc96e46cfcdb23acce5c01e2477` | |
| 20:16:23 | 1 023 228 | `a7148e5b54e5b56753ca77af9e31b9b60c9b084e901f6481bd2697b3f7f8b4fd` | **historical hash reproduced** |
| 20:17:35 | 1 023 271 | `ed3207eb914d89708bff44a5f8391208dff8e317b6319e09a05cb9de52d9ff00` | |

The four timed downloads were saved with their headers, and each digest came with a different `ETag`. The server sends `Cache-Control: s-maxage=60, stale-while-revalidate=3540`. A byte comparison of the variants found three kinds of difference: the value of an embedded form token, a query string from the request that filled the shared cache, and the order of streamed script chunks. The article text was not compared across the live variants. The two independent reviews of PR #16 each reported two downloads with `a7148e5b…` and 1 023 228 bytes, using the same `curl.exe` options. Those downloads were not repeated here. *Hypothesis, not verified:* the shared cache holds several renderings, and the one served depends on when the request arrives.

### Inaccessible or unresolved sources

| # | Source | Status | What is missing / next step |
|---|---|---|---|
| U1 | S03 live PDF `https://eprint.iacr.org/2025/2203.pdf` | **Inaccessible to automated retrieval**: HTTP 403 with a Cloudflare "Just a moment..." challenge (tried three User-Agent strings). The landing page and Wayback copy were reachable. | A human should download the PDF in a browser and compare its SHA-256 with the record above. The archive version list (`/archive/versions/2025/2203`) also returned 403. |
| U2 | S03 companion scripts `BlockstreamResearch/SPHINCS-Parameters` (paper ref. [6]) | Not pinned as part of R01. HEAD observed at `b84af7a921639217e6f5e3368294bca5facd735a` (2026-12-01); GitHub API reports **no licence**. | Pin and check licence in R04/R05 before running or redistributing scripts. |
| U3 | S04(a) mailing-list thread | **Pinned through an archive capture (fix round 1); partly open.** The live Google Groups page is dynamic (view counter, scripts) and its hash does not reproduce. The archive capture `20261202231608id_` does reproduce (see the S04 row and the cross-checks), and every passage cited by C16–C21 was found in it. Remaining limits: the artifact is Google Groups' rendering of the thread, not the raw messages; sender addresses are hidden; the displayed dates have no time zone; the capture is 3 days older than the first live fetch, but shows the same 8 messages. | If a claim ever depends on exact message bytes or headers, get the raw messages from a stable mailing-list archive and hash them. |
| U4 | S05 blog post | **Pinned through an archive capture (fix round 1); partly open.** The post has no version identifier, and the live bytes are not stable. The historical live hash `a7148e5b…` does reproduce: each of the two independent reviews of PR #16 reported two matching downloads, and 1 of the 9 downloads in fix round 2 matched. The other 8 gave three other digests (see "Live S05 measurements"). Fix round 1 wrongly said that the live hash does not reproduce. The capture `20260512150411id_` (publication day) reproduces, and every passage cited by C20–C26 was found in it. The same passages are also present in the 2026-11-15 capture. The four captures (2026-05-12, 2026-06-08, 2026-09-24, 2026-11-15) still have four different digests. The rest of the article text was not diffed, so other edits after publication are not ruled out. Rights are reserved, so the content is not mirrored here. | Diff the full article text of the four captures if a new claim relies on a passage not listed in C20–C26. |
| U5 | S08 alternate bytes | **Resolved (fix round 1): truncated capture, not a different revision.** Wayback holds a second digest `ZXBZ4BRIEHSFQP666HRKLVORL64WLXLM` for the same URL (captures 2024-09-08, 2024-10-10). The capture `20240908153608id_` has SHA-256 `9d9dbebebcd8a66451d98b2298ef4631d9afdee50b20099b77814c0af43283f3`. It is exactly 1 048 576 bytes (2^20) and a byte-for-byte prefix of the pinned PDF (1 055 752 bytes). It lacks the final `%%EOF` at offset 1 055 745 and contains only the two earlier ones, at offsets 534 and 849 764. | None for R01. Do not use the alternate capture. |
| U6 | S08 licence | **Open: the licence status is unknown.** The text extracted from the pinned PDF (`pdftotext -layout`) contains no copyright, licence or public-domain statement. A case-insensitive search for `copyright`, `licen[cs]e`, `public domain`, `17 U.S.C`, `free of charge` and `reproduc` found only the export-control clause and the "available free of charge" DOI line. NIST publications are *generally* US-government works (17 U.S.C. § 105), but this was **not verified** for this document and is not assumed. Until then, this repository does not redistribute the PDF and only cites short values from it (C36–C39). | A human should confirm the status with NIST's own copyright or fair-use statement before any redistribution. |
| U7 | Linked but unpinned | SHRINCS security analysis (`SHRINCS/Security-Analysis`, cited in S04(b) and S07), Delving Bitcoin threads cited in S07 (joint statement, PQ signatures on the stack, NAEST), `shrincs-bip` PR #76 (stack-limit draft), SP 800-230 (cited in S08 footnote 20), and the Blockstream repos named in S05 (`shrincs-cpp`, `shrincs-simplicity-verifier`, `shrincs-specification`). | Out of R01 scope (S01–S08 only); pin before any claim depends on them. |
| U8 | Rendered Optech pages (S06, S07) | The register pins the Jekyll **source** files; the rendered HTML at bitcoinops.org was not hashed. Rendering could differ, for example in the reference-link expansion. | Acceptable for claims; re-check rendering only if a claim depends on a rendered link. |

## Evidence record template

Source ID; exact version/commit; date; archival URL; SHA-256 of artifact; license; claim; location (section/page); assumptions; reproduction steps; observed output; reviewer; confidence; open objections. Keep raw logs and negative results. Never infer authors' motives from curve choice alone.

## Pinned evidence records S16–S24 (R04)

Retrieved 2026-12-06 UTC. SHA-256 covers the exact downloaded bytes. S18–S23 are the NIST Automated Cryptographic Validation Protocol (ACVP) public sample vectors in release v1.1.0.44, with `vsId=53`, `algorithm=SLH-DSA`, `revision=FIPS205`, and `isSample=true`. The repository's MIT license applies to the R04 adapter and tests. R04 fetches and verifies upstream files locally and carries no copies of the upstream sources, binaries, or vector JSON.

| ID | Pinned artifact | Exact revision | SHA-256 of artifact (bytes) | License (as stated by source) | Archive / immutable URL |
|---|---|---|---|---|---|
| S16 | PQ Code Package `slhdsa-c` source tarball | `4d41884ab277ad7511fdc54123744a565b79b9a1` | `65ee67e78b341f0f258563b26c8b4167055f805ee2f0b4cef90a09c86cd70025` (108 096) | Apache-2.0 OR ISC OR MIT in C source headers and included `LICENSE` | https://codeload.github.com/pq-code-package/slhdsa-c/tar.gz/4d41884ab277ad7511fdc54123744a565b79b9a1 |
| S17 | OpenSSL 3.5.6 source tarball | tag `openssl-3.5.6`, commit `286ddeaac037533bbdce65b3c689e3f7ffebf0f6` | `135c4c043db5d480d7dd4d3c0e96f0cb3cbee574e48c3cc505c540e65ffa1746` (53 312 784) | Apache-2.0 in `LICENSE.txt` and SLH-DSA provider source headers | https://codeload.github.com/openssl/openssl/tar.gz/286ddeaac037533bbdce65b3c689e3f7ffebf0f6 |
| S18 | NIST ACVP keyGen prompt | `c719d09ba78c58c8a2083f0967c23fafb2e088bc` | `20a6614abc77fb6e9a6046727e07eddcd1d49bfad6d9b2cd6b8f01b5e05c2dc6` (32 454) | Vector-specific license unverified (U9) | https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/SLH-DSA-keyGen-FIPS205/prompt.json |
| S19 | NIST ACVP keyGen expected results | same commit as S18 | `d3f5ba0b5e729b1dfe7907ef8fd600b6318e98c2879baec73dbad8c1e55ad092` (45 192) | Vector-specific license unverified (U9) | https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/SLH-DSA-keyGen-FIPS205/expectedResults.json |
| S20 | NIST ACVP sigGen prompt | same commit as S18 | `b261941fdb250fa3f8613a1109b344d40fc96907afc327b0517780b387d4ed8a` (5 570 836) | Vector-specific license unverified (U9) | https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/SLH-DSA-sigGen-FIPS205/prompt.json |
| S21 | NIST ACVP sigGen expected results | same commit as S18 | `4e0954ddcb751fd081ac46dcf96333cffb628ac6d1fcf1302804cd685b5cdeaf` (32 595 492) | Vector-specific license unverified (U9) | https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/SLH-DSA-sigGen-FIPS205/expectedResults.json |
| S22 | NIST ACVP sigVer prompt | same commit as S18 | `42c00dcb860901b310ab6b3b3e25c6cb18d473306cb6a173a8675e93c88245ad` (30 579 590) | Vector-specific license unverified (U9) | https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/SLH-DSA-sigVer-FIPS205/prompt.json |
| S23 | NIST ACVP sigVer expected results | same commit as S18 | `f7a5744806df55bd603fbefc637f438756246f963cd5160c5596ec3c7919d3fe` (39 216) | Vector-specific license unverified (U9) | https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/SLH-DSA-sigVer-FIPS205/expectedResults.json |
| S24 | NIST ACVP-Server README and license notice | same commit as S18 | `46e2f346d7ba4755427bd34dac35b091567ebc6778838ab839565d5724525e39` (21 473) | NIST-developed software notice in the License section (U9) | https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/README.md |

### R04 inaccessible or unresolved sources

| # | Source | Status | What is missing / next step |
|---|---|---|---|
| U9 | S18–S24 ACVP vector license | The six JSON artifacts and the README were reachable. The GitHub repository license API returned HTTP 404. The pinned README notice covers NIST-developed software and the JSON files contain no license field. | Applicability of the notice to generated vector JSON is unverified. The [reproduction command](R04-slh-dsa-baseline.md#reproduction) downloads the pinned JSON for local use. Obtain explicit license confirmation before redistributing it. |

## Pinned evidence records S30–S36 (R02)

Added in R02 on 2026-12-06 by an AI research agent (claude-sonnet-5-5); local workstation time about 18:00–18:10, UTC offset not recorded. **All seven artifacts were retrieved from the Internet Archive, not from their origin hosts (US02-1).** Each was downloaded with `curl 8.11.0` from the `id_` capture below, hashed with GNU coreutils `sha256sum` 8.32, and re-downloaded once with identical bytes. For each artifact, the SHA-1 (base32) of the bytes equals the digest that the Wayback CDX index lists for the capture, and the CDX lists the same digest for the later captures named in the "Stability" column. The pin records *what was read*, not that its content is correct. S01–S08 are not re-pinned. Artifacts are not committed here. The extracted text of every PDF below lost superscripts or radical signs in some places (N9 in [CLAIMS.md](CLAIMS.md)); claims that depend on those places say so.

| ID | Pinned artifact | Exact revision | SHA-256 of artifact (bytes) | License (as stated by source) | Archive / immutable URL |
|---|---|---|---|---|---|
| S30 | Hülsing & Kudinov, "Recovering the tight security proof of SPHINCS+", ePrint 2022/346, PDF | title page "Date: August 19, 2022"; landing page history: received 2022-03-14, "2022-08-19: last of 2 revisions" | `80dcd11e56448d07e2a2465a11ef1a9ca8f4561387abeb3fabdd6d40d4ffe3c3` (997 588) | CC BY (landing page capture `20251116051223`, bytes SHA-256 `6ae96ecc80751e24935ff53d1ae7cc138cacaae57281639c5a75eb535540244e`; licence version not stated) | https://web.archive.org/web/20250629161148id_/https://eprint.iacr.org/2022/346.pdf |
| S31 | NIST "Submission Requirements and Evaluation Criteria for the Post-Quantum Cryptography Standardization Process", PDF | no version identifier or date inside the text (submission deadline "November 30, 2017"); the NIST file name ends `final-dec-2016` | `441fa7d5aacb1daeb203f1715521e176fcf78456dcc30702197c6b71b7488a0b` (230 881) | **Unknown.** The text has patent-licence and waiver language for submitters but no copyright or licence statement for the document itself; this repository does not redistribute it | https://web.archive.org/web/20261203001538id_/https://csrc.nist.gov/CSRC/media/Projects/Post-Quantum-Cryptography/documents/call-for-proposals-final-dec-2016.pdf |
| S32 | Zalka, "Grover's quantum searching algorithm is optimal", arXiv quant-ph/9711070v2, PDF | v2, 2 Dec 1999 (stamp on the PDF; abstract page: "last revised 2 Dec 1999 (this version, v2)") | `5a65281cdca1eba79185adf9d5833243cba899270fb9a3b8b497dff171e1d169` (142 557) | arXiv licence link `arxiv.org/licenses/assumed-1991-2003/` on the abstract page (capture `20261201011707`, bytes SHA-256 `2e83f5421267a77509e748427a3de512f1f9b999c9de9514a057c657ae87dd12`); text of that licence not read | https://web.archive.org/web/20260812015227id_/https://arxiv.org/pdf/quant-ph/9711070 |
| S33 | Banegas & Bernstein, "Low-communication parallel quantum multi-target preimage search", ePrint 2017/789, PDF | title page "Date: 2017.08.18"; landing page history: received 2017-08-21, no later revision listed | `7a1e6d8cec634f8537b685f978ebbabfb9353881ea7770f1bbc46ff194a5e64a` (302 711) | CC BY (landing page capture `20251124180135`, bytes SHA-256 `ee0d02dbbf314a8fab5b1cf95ab6e70ee6ce842ae122e424da6545c88287367f`; licence version not stated) | https://web.archive.org/web/20220119041712id_/https://eprint.iacr.org/2017/789.pdf |
| S34 | Amy, Di Matteo, Gheorghiu, Mosca, Parent & Schanck, "Estimating the cost of generic quantum pre-image attacks on SHA-2 and SHA-3", ePrint 2016/992, PDF | landing page history: received 2016-10-17, "2016-11-30: revised" | `b0c6b5f2387de21bc4a833f302f68efe25ccad21084f0cd1045d3f60ae8ca23b` (495 224) | CC BY (landing page capture `20261020003306`, bytes SHA-256 `95b9dfcf5c9f7b169b8b77735c3aba587fb037e6bd77cc84a94aeafb9c3d5a28`; licence version not stated) | https://web.archive.org/web/20260921020910id_/https://eprint.iacr.org/2016/992.pdf |
| S35 | Roetteler, Naehrig, Svore & Lauter, "Quantum resource estimates for computing elliptic curve discrete logarithms", arXiv 1706.06752v3, PDF | v3, 31 Oct 2017 (stamp on the PDF; abstract page: "last revised 31 Oct 2017 (this version, v3)") | `9d761d0a72c0fd395778487c29b667aecaa3505a898de98bf5a114a70328c941` (866 330) | arXiv non-exclusive distribution licence `arxiv.org/licenses/nonexclusive-distrib/1.0/` on the abstract page (capture `20261205012428`, bytes SHA-256 `610e777316ed736992637b9a89d0fc0469a973305a0525d42a0278660e2e8da5`); the licence text was not read and its terms for redistribution were not checked | https://web.archive.org/web/20261012021009id_/https://arxiv.org/pdf/1706.06752 |
| S36 | NIST SP 800-230 ipd (Initial Public Draft), "Additional SLH-DSA Parameter Sets for Limited-Signature Use Cases", Dang & Moody, DOI 10.6028/NIST.SP.800-230.ipd, PDF | title page "April 2026"; "Public Comments Period: April 13, 2026 – June 12, 2026"; "Approved … on YYYY-MM-DD [Will be added to final publication.]" | `62d092f787a1f79260454bf332b642ff3b5b73dbcce2678a133a1406065e452e` (282 069) | The document states: "may be used by nongovernmental organizations on a voluntary basis and is not subject to copyright in the United States. Attribution would, however, be appreciated by NIST." (disclaimer page) | https://web.archive.org/web/20260607003236id_/https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-230.ipd.pdf |

Stability (archive captures with the same CDX digest as the pinned one): S30 `20251214064307`, `20260121040357`; S31 `20261203095056`, `20261203125959` (all three captures fall on 2026-12-03, so stability over time is **not** shown); S32 `20261018231410`, `20261202111425`; S33 none (the only capture listed with status 200 in the query window); S34 `20260926150334`, `20260930055623`; S35 `20261105070202`, `20261201071110`; S36 `20260928065228`, `20261103121733`.

Retrieval commands (same `id_` pattern as R01; do not pass `--compressed`):

```sh
W=https://web.archive.org/web
curl -sSfL -o hk-2022-346.pdf          "$W/20250629161148id_/https://eprint.iacr.org/2022/346.pdf"
curl -sSfL -o nist-pqc-call-2016.pdf   "$W/20261203001538id_/https://csrc.nist.gov/CSRC/media/Projects/Post-Quantum-Cryptography/documents/call-for-proposals-final-dec-2016.pdf"
curl -sSfL -o zalka-9711070.pdf        "$W/20260812015227id_/https://arxiv.org/pdf/quant-ph/9711070"
curl -sSfL -o bb-2017-789.pdf          "$W/20220119041712id_/https://eprint.iacr.org/2017/789.pdf"
curl -sSfL -o amy-2016-992.pdf         "$W/20260921020910id_/https://eprint.iacr.org/2016/992.pdf"
curl -sSfL -o roetteler-1706-06752.pdf "$W/20261012021009id_/https://arxiv.org/pdf/1706.06752"
curl -sSfL -o nist-sp-800-230-ipd.pdf  "$W/20260607003236id_/https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-230.ipd.pdf"
sha256sum hk-2022-346.pdf nist-pqc-call-2016.pdf zalka-9711070.pdf bb-2017-789.pdf amy-2016-992.pdf roetteler-1706-06752.pdf nist-sp-800-230-ipd.pdf
```

### Inaccessible or unresolved sources (R02)

| # | Source | Status | What is missing / next step |
|---|---|---|---|
| US02-1 | Origin hosts of S30–S36 | Not fetched. All seven artifacts come from Wayback `id_` captures, and their SHA-1 matches the CDX digests. The origin copies were not compared. | A human downloads each from its origin and compares SHA-256. The S03 live PDF problem (U1) may recur for ePrint. |
| US02-2 | S31 licence and revision | No copyright or licence statement and no version label were found in the text. The capture is the only evidence of the date. | Confirm with NIST before any redistribution. |
| US02-3 | S32 and S35 licence text | Licence links were recorded but the licence texts were not read. | Read arXiv's licence pages before any redistribution. |
| US02-4 | SP 800-230 later status | S36 is an Initial Public Draft; no later capture was found (absence of a capture is not proof of absence). | Check NIST before relying on S36 as approved. |
| US02-5 | Later literature on Shor and Grover resource estimates | Not pinned. S35 is from 2017 and S34 from 2016; newer estimates may differ in either direction. | Pin candidates before any number is used beyond the parameter grids of R02. |
| US02-6 | Primary sources behind S30 Table 1 constants and S03 p.31 "factors" | The S30 Table 1 constants are unstated (Θ forms only). In fix round 1 the S03 p.31 phrase "factors up to 32" was read on the page image of the pinned PDF: it is the ordinary numeral 32, not a lost exponent. How S03 derives "about 10 bits" from it is not shown in the text read. | A human checks S30's proof for the constants and S03's cited bounds (R02 §8, UR02-2, UR02-3). |

## Pinned evidence records S40–S59 (R03)

- **S40 — Bitcoin Core source archive.** Tag `v29.0`, annotated tag object `be613e616f499adaf841042de54bdc8e5e885328`, peeled commit `f490f5562d4b20857ef8d042c050763795fd43da`. Retrieved 2026-12-07 UTC. SHA-256 `0411727f61e013b11effe21275d9b36950b9f7e86ae301ab67c830a0bf7e9075` (12,941,163 bytes of downloaded gzip). License: MIT in root `COPYING`; vendored secp256k1 has a separate MIT `src/secp256k1/COPYING`. Tag resolution and one extracted file's Git blob identity were checked through GitHub's API. [Commit archive](https://codeload.github.com/bitcoin/bitcoin/tar.gz/f490f5562d4b20857ef8d042c050763795fd43da)
- **S41 — Bitcoin Optech newsletter source, 2025-04-04.** `_posts/en/newsletters/2025-04-04-newsletter.md`, commit `4ab88bb0f76bfbdfec2db37efbd6ca79aca4a752`. Retrieved 2026-12-07 UTC. SHA-256 `353cbb4636929bf6d5e8b6809fccfdb8ac862b17eca56c845d48c3632292f0ea` (47,630 bytes). License: MIT, same tree and `LICENSE.txt` as S06 and S07. It records arguments around restrictions, including the issue of timelocks extending beyond a deadline. The discussion summary is evidence of the arguments reported there. [Pinned raw source](https://raw.githubusercontent.com/bitcoinops/bitcoinops.github.io/4ab88bb0f76bfbdfec2db37efbd6ca79aca4a752/_posts/en/newsletters/2025-04-04-newsletter.md)

### R03 inaccessible or unresolved sources

S40 and S41 were accessible. The trace uses the commit archive and does not establish signed-tag or release-distribution authenticity. S41's linked primary discussion and rescue implementation evidence remain unpinned in R03; the policy question stays open. Discovery references S13 and S14 were not needed to derive the code observations, and no formal reduction or independent proof was established from them. External mnemonic and signer implementations are unevaluated. The archive and search commands and their observed output are in the [R03 report](R03-bitcoin-core-dependencies.md#reproduction-and-raw-evidence).

## Watch 2026-12-07

Sources S60–S68 of the watch dated 2026-12-07 (tracking [issue #24](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/24)). They were **retrieved on 2026-12-09, 17:34–17:38 ET (22:34–22:38 UTC)** by an AI research agent (claude-sonnet-5-5), so they show the state of each source on that day, not on 2026-12-07. S69–S79 are unused. SHA-256 values are of the exact bytes downloaded (`curl` 8.11.0, `sha256sum` 8.32). A pin records *what was read*, not that its content is correct. No artifact is committed here. Pinning a source does not endorse it, and no authority, vendor or institution named below is treated as an argument ([ADR 0002](../docs/decisions/0002-verification-first.md)). One claim per source is in the [claim register](CLAIMS.md). The pinning agent is a model made by the publisher of S61; no assessment of S61 is made here, and a review of any later assessment should take this into account.

| ID | Source | Role |
|---|---|---|
| S60 | [Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities (ONCD, NSA, CISA; 2026-12-02)](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities) | **Context signal, not an authority.** It names no algorithm. No conclusion is drawn from it |
| S61 | [Anthropic, "Galactic quasi-polynomial quantum algorithms for integral and module lattices" (November 2026)](https://github.com/anthropics/formal-math/blob/6bb031d7ecd6f25331359cd20e5d4333f389da9b/lattices/papers/01-quasi-polynomial-quantum-algorithms.pdf) | Primary source of the stated results. Not read in full; proofs not checked. **Applicability to ML-DSA is an open question** |
| S62 | [CIRG, "Initial Assessment of Anthropic's Findings on Lattice Cryptography" (2026-11-30)](https://cirg.org/statements/1/) | Secondary source on S61. Not evidence for any property of S61 |
| S63 | [Delving Bitcoin topic 3288, "Separate leaf types for ECC and PQC scripts"](https://delvingbitcoin.org/t/separate-leaf-types-for-ecc-and-pqc-scripts/3288) | Design discussion linked to issue #24. A discussion, not a specification |
| S64 | [`bitcoin/bips` pull request #2398, P2MR ML-DSA-65 transaction authorization](https://github.com/bitcoin/bips/pull/2398) | Draft proposal; open and not merged at retrieval |
| S65 | [`bitcoin/bips` pull request #2388, BIP 360 depth-zero script execution](https://github.com/bitcoin/bips/pull/2388) | **Merged** on 2026-12-09, before retrieval. Changes the BIP 360 text pinned as S01; see the C103 dependency note in the claim register |
| S66 | [`bitcoin/bips` pull request #2294, BIP 362 output public key exposure classification](https://github.com/bitcoin/bips/pull/2294) | Draft proposal; open and not merged at retrieval |
| S67 | [ePrint 2026/1916, ECDLP resource estimate for secp256k1 on a trapped-ion architecture](https://eprint.iacr.org/2026/1916) | Resource **estimate** for the elliptic-curve discrete logarithm. Not a demonstration |
| S68 | [ePrint 2026/2194, black-box impossibility result for threshold signing of standard hash-based signatures](https://eprint.iacr.org/2026/2194) | Bears on multisig and self-custody (ADR 0002): whether a threshold key can replace several on-chain keys for hash-based signatures. **No conclusion for this project until the paper is read and checked** |

### Pinned evidence records S60–S68

| ID | Pinned artifact | Exact revision | SHA-256 of artifact (bytes) | License | Archive / immutable URL |
|---|---|---|---|---|---|
| S60 | HTML of the statement page | "Released December 02, 2026"; no version identifier | live: `181c66cd91388c5937a0faf1e38006c8ac1380a25854f29c0d5500c113220362` (57 960). Archive capture, after gunzip: `069e3a9c518228905bb138c05ec6e9dca84a2d699d46f9793aa978c239cbb395` (57 960); as served (gzip): `3a2cfedc13af15ed07544fbb08bde2311b9f25cce9974bc4e91834bc834215d9`. Page bytes differ; the text from "Released December 02" to "Related Articles" is identical. The live hash does not reproduce (see UW-5) | **Not verified.** No licence statement found on the page | https://web.archive.org/web/20261209100708id_/https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities |
| S61 | `lattices/papers/01-quasi-polynomial-quantum-algorithms.pdf` in `anthropics/formal-math` (283 pages) | repo commit `6bb031d7ecd6f25331359cd20e5d4333f389da9b` (main, 2026-12-02T18:16:55Z); last commit touching the file `44431b0b294e191241f480adc840c811fda1f44e` (2026-11-30); git blob `7923d429bb02cff07f82cf4959090bba23b36d74` | `7b71950d47bea41760b3e32908c7f90f470074d2d8e289c5daec01c139559b22` (2 777 948) | Apache-2.0: `lattices/NOTICE` states that the papers are included under it; `LICENSE` and `lattices/LICENSE` are the Apache 2.0 text (git blob `261eeb9e9f8b2b4b0d119366dda99c6fd7d35c64`). No licence mention found in the PDF text | https://raw.githubusercontent.com/anthropics/formal-math/6bb031d7ecd6f25331359cd20e5d4333f389da9b/lattices/papers/01-quasi-polynomial-quantum-algorithms.pdf |
| S62 | HTML of the statement | dated November 30, 2026; no version identifier | `778ea625971b4ceaa59a18072444ffb51cb2b8be9d392f3a7887330b84177246` (11 053); the archive capture is byte-identical | **Not verified.** No licence statement found on the page | https://web.archive.org/web/20261208221307id_/https://cirg.org/statements/1/ |
| S63 | Topic JSON (`…/3288.json`) | **19 posts** at retrieval, post ids `9417` to `9789`; created 2026-12-06T22:28:52Z; last post 2026-12-09T21:58:08Z. Issue #24 recorded 6 posts on 2026-12-07 | live: `10ec921f449441833aba8df60dc7fb69d73db5b488516e9fd3610fbb34f3bef9` (101 797). Archive capture made at retrieval, as served (gzip): `e50bac508e0e631693f00a6be89c04f418db71008bf7cf996ab90a6823fcbade`. The 19 post bodies and versions are identical in both. The live JSON holds changing counters, so its hash is not expected to reproduce | **Not verified.** The forum terms page says submitted content belongs to the poster; no open licence found for this topic | https://web.archive.org/web/20261209223742id_/https://delvingbitcoin.org/t/separate-leaf-types-for-ecc-and-pqc-scripts/3288.json |
| S64 | `bip-p2mr-mldsa65.md` at the PR head | head `65722eafdf7ca42a8461d1df0c7367169da86ff9`; base `8a959f1c18583398b56f5e727c26ce2d2619020e`; **open, `mergedAt` null**, updated 2026-12-09T21:59:00Z; git blob `3d55212c8a0ddac3504a6180ba4f8141966db6c0` | `b62e1be37259319a0f8cbf92dab6be6046e5d0d8057fcab3609eaaa5f38e492c` (12 538) | BSD-3-Clause (preamble and Copyright section) | https://github.com/bitcoin/bips/blob/65722eafdf7ca42a8461d1df0c7367169da86ff9/bip-p2mr-mldsa65.md |
| S65 | `bip-0360.mediawiki` at the PR head and at the merge commit (identical bytes) | head `59520473c15be207f36155a0c83f0351de260436`; base `c597d68e983096f623817c9feb1692d46722eb89` (the S01 repo commit); **merged 2026-12-09T15:20:18Z**, merge commit `c1adae92e056679a24d0849d46a9909e5f3cbf93`; git blob `7f8ab5f1fad8ee4957d25e1133816dd5d113cb7b`; header `Version: 0.13.0`, `Status: Draft`. The PR also changes `bip-0360/ref-impl/common/tests/data/p2mr_spending.json` (git blob `77330a1c33e163eb81d6321660c29fd069db3720`) | BIP: `26573af2d70fd099f065824f8ce768a4f4f16e1eca98406e3a4632949b3f79c1` (35 782). Vector file at the head: `99f1e3eaf672f1b19370503ac037edd191a54d95692a3aa67e0dc552794ed49e` (142 473) | BSD-3-Clause (header `License:` field) | https://github.com/bitcoin/bips/blob/c1adae92e056679a24d0849d46a9909e5f3cbf93/bip-0360.mediawiki |
| S66 | `bip-0362.md` at the PR head | head `89b9ef8ea23564372654097ddc5e0618172a7a8d`; base `f9cff97a6baa76ad213fbc4acfb286e016efdbef`; **open, `mergedAt` null**, updated 2026-12-09T14:41:59Z; header `Version: 0.8.1`; git blob `71c509fef6dd0b254e802a6a0d5c14d614516a00`. The head recorded on 2026-12-07, `b5d67cb77d7c0d9162b3371412b2d85f1de06116`, is 29 commits behind this one | `6fdb3e014f48b64e8a44b3918be5500250aaf44ddea1dae7e27a17986f42ebc6` (38 758) | BSD-2-Clause OR CC0-1.0 (preamble and Copyright section) | https://github.com/bitcoin/bips/blob/89b9ef8ea23564372654097ddc5e0618172a7a8d/bip-0362.md |
| S67 | ePrint 2026/1916 PDF (70 pages) | title page "Dated: September 7, 2026"; landing page history: received 2026-09-08, approved 2026-09-10, no later revision listed | PDF: `94d77219a5793fbcd1141b7b8a80991570629244ca4e9aa5e5ff7f72c53b6102` (1 685 959). Landing page: `beba1da0118d123748f31f2f885eab1e2479e231db49bbe96b6dd8703321a97e` (20 541), byte-identical to capture `20261205154359` | CC BY 4.0 (licence link on the landing page) | https://web.archive.org/web/20260918234438id_/https://eprint.iacr.org/2026/1916.pdf |
| S68 | ePrint 2026/2194 PDF (27 pages) | title page "September 23, 2026"; landing page history: received 2026-09-23, approved 2026-09-26, no later revision listed | PDF: `40e40994db86599b2f4b70a182a6938c7a82350fbeaf0902cf4a62fb0fe94839` (689 433). Landing page: `4a915bc13a99195a05366e6d3ba44dfa9c688add7fd92d6ef165dca992fe70f2` (16 140), byte-identical after gunzip to capture `20261209223816`, made at retrieval | CC BY 4.0 (licence link on the landing page) | https://web.archive.org/web/20260928162400id_/https://eprint.iacr.org/2026/2194.pdf |

### Integrity cross-checks (S60–S68)

- S61, S64, S65, S66: `git hash-object` of each downloaded file equals the blob SHA that the GitHub API reports, so the bytes are tied to the commit.
- S62: SHA-1 (base32) of the live page is `IJ2IH3DKZZP45YUGLZZXRLF5GL2GGYS3`, equal to the CDX digest of capture `20261208221307`.
- S67: SHA-1 (base32) of the PDF is `MQHVJANPYM4TFZHUT2L34NKRM4WQEXPQ`, equal to the CDX digest of capture `20260918234438`.
- S68: SHA-1 (base32) of the PDF is `UUPDRMCVLLW5TOTSYLSHJA5M3GIIYQ6X`, equal to the CDX digest of capture `20260928162400`.

### Inaccessible or unresolved sources (watch 2026-12-07)

| # | Source | Status | What is missing / next step |
|---|---|---|---|
| UW-1 | S67 and S68 origin PDFs (`eprint.iacr.org/2026/<number>.pdf`) | **Inaccessible to automated retrieval**: HTTP 403 on both. The landing pages and the Wayback PDFs were reachable. The PDFs pinned here come from the archive and were not compared with the origin. | A human downloads each PDF in a browser and compares SHA-256. |
| UW-2 | Licences of S60, S62, S63 | **Not verified.** | Do not redistribute these texts; confirm with each publisher before any redistribution. |
| UW-3 | S61 Lean formalization and papers 2–4 in the same folder | Not pinned beyond the repository commit, not built, not checked. | Needed before any statement about the correctness of S61. |
| UW-4 | Linked sources inside S63 and S64 (other threads, a social-media post cited in S63, the S64 reference implementation) | Not pinned. | Pin before any claim depends on them. |
| UW-5 | S60 and S63 live bytes | **Not stable.** A second download a few minutes after the first gave different SHA-256 values for both. The S60 article text, and the S63 post count, bodies and versions, were identical to the first download. The other eight files of the retrieval commands reproduced. | Compare content, not live-page hashes. For fixed bytes, use the archive captures. |

Retrieval commands (do not pass `--compressed`):

```sh
curl -sSfL -o cisa.html https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities
curl -sSfL -o cirg1.html https://cirg.org/statements/1/
curl -sSfL -o delving-3288.json https://delvingbitcoin.org/t/separate-leaf-types-for-ecc-and-pqc-scripts/3288.json
curl -sSfL -o anthropic-01.pdf https://raw.githubusercontent.com/anthropics/formal-math/6bb031d7ecd6f25331359cd20e5d4333f389da9b/lattices/papers/01-quasi-polynomial-quantum-algorithms.pdf
R=https://raw.githubusercontent.com/bitcoin/bips
curl -sSfL -o bip-pr2398.md $R/65722eafdf7ca42a8461d1df0c7367169da86ff9/bip-p2mr-mldsa65.md
curl -sSfL -o bip-0360-2388.mediawiki $R/c1adae92e056679a24d0849d46a9909e5f3cbf93/bip-0360.mediawiki
curl -sSfL -o p2mr_spending.json $R/59520473c15be207f36155a0c83f0351de260436/bip-0360/ref-impl/common/tests/data/p2mr_spending.json
curl -sSfL -o bip-pr2294.md $R/89b9ef8ea23564372654097ddc5e0618172a7a8d/bip-0362.md
curl -sSfL -o eprint-2026-1916.pdf https://web.archive.org/web/20260918234438id_/https://eprint.iacr.org/2026/1916.pdf
curl -sSfL -o eprint-2026-2194.pdf https://web.archive.org/web/20260928162400id_/https://eprint.iacr.org/2026/2194.pdf
sha256sum cisa.html cirg1.html delving-3288.json anthropic-01.pdf bip-pr2398.md bip-0360-2388.mediawiki p2mr_spending.json bip-pr2294.md eprint-2026-1916.pdf eprint-2026-2194.pdf
```

## R04 follow-up (ADR 0002)

Primary-source bytes retrieved and hashed on 2026-12-09 UTC. S08 was retrieved from [the origin](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf) and matched the original SHA-256 and byte count. S16–S24 are unchanged pins. The files below are fetch-only for this work. [Reproduction and outputs](R04-followup-adr0002.md#reproduction-and-raw-evidence)

| ID | Artifact and revision | SHA-256 (bytes) | License or license limit |
|---|---|---|---|
| S80 | [SPHINCS+ round 3 submission specification](https://sphincs.org/data/sphincs+-round3-specification.pdf), 2020-10-01 | `540968e4d58cb582d5f85636beed7a10894622ed8b99a7a863f85996869743c6` (962,882) | PDF-specific redistribution grant unverified. Only the described parameters, formulas and bounds are summarized. |
| S81 | [SPHINCS+ round 3.1 submission specification](https://sphincs.org/data/sphincs+-r3.1-specification.pdf), 2022-06-10 | `1169896fff4160e7a294162b8a3e061ffdf1888f3925f5614532c28bd3473c4a` (1,017,014) | PDF-specific redistribution grant unverified. |
| S82 | [Botan 3.15.0 development source archive](https://codeload.github.com/randombit/botan/tar.gz/bc4dc9602d9d919e1336ee119fb68bdd43577082) at `bc4dc9602d9d919e1336ee119fb68bdd43577082` | `7d727e956a725cd845c20a9305270bfaa6d6080ac1cf2ae981b277945d23be8c` (15,937,957) | Simplified BSD (BSD-2-Clause) in the root `license.txt`. The selected vector file has provenance comments and no separate terms. The generator and Botan implementation point to the root license. |
| S83 | [NIST data and software policy](https://www.nist.gov/open/license), live HTML snapshot checked on 2026-12-09 | `6413ee6dd6a0ea778407126b0d72ae2a4f1543852235f77485f05fe7d34cd273` (93,614) | Policy text consulted for terms. Its separate data and software statements have conditions and provide no specific ACVP JSON classification. |
| S84 | [Official CPython Linux image](https://hub.docker.com/_/python), `3.12.16-bookworm`, Dockerfile repo revision `3d7e95597e56a415d9e4abc0f15877e005d2cb2e` | OCI index `sha256:d1f53c761efb83cc3c238a8ee02e85384c7482f2b282fcbc817e5a38e3d55cd7`. Selected linux/amd64 manifest `sha256:1e779b7cd34cfa31225685e16e8a09af62eebdc4901ad95e9858c4764338b596`. | [Image recipe MIT terms](https://raw.githubusercontent.com/docker-library/python/3d7e95597e56a415d9e4abc0f15877e005d2cb2e/LICENSE) (`0a3ffdfc4f368b76ae1140b5fbe2f2f69ee76ee00a3024e8a09ca9b2e265186f`). CPython uses PSF terms. Debian and its tools retain their individual package terms, including GPL for GCC and LGPL for glibc. The digest freezes the complete build environment. |
| S85 | [FIPS 180-4](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.180-4.pdf), August 2015, DOI 10.6028/NIST.FIPS.180-4 | `0455b406d89648d20cbde375561e19c245b9815e894164c2670772e3d54deb82` (833,315) | PDF-specific redistribution grant unverified in this trace. |
| S86 | [FIPS 198-1](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.198-1.pdf), July 2008, DOI 10.6028/NIST.FIPS.198-1 | `67661ba1407b391c799ff407471de18f36697af51d78a777e817c067ac30da23` (129,454) | PDF-specific redistribution grant unverified in this trace. |
| S87 | [RFC 8017](https://www.rfc-editor.org/rfc/rfc8017.txt), November 2016 | `1e72dc473d18df3fc5598cdc12795a9f18f36f1aef15abc23a55eb0d58151d11` (154,696) | IETF Trust notice and BCP 78 terms. Code Components carry the Simplified BSD terms described in the notice. |

S82 file hashes from the pinned tree:

- [`src/tests/data/pubkey/slh_dsa.vec`](https://raw.githubusercontent.com/randombit/botan/bc4dc9602d9d919e1336ee119fb68bdd43577082/src/tests/data/pubkey/slh_dsa.vec) has SHA-256 `76c633616aeb866ff677045158d98eb87b29fc5bc1f2da019982388d4d8197e8` (8,387 bytes). The [introduction commit](https://github.com/randombit/botan/commit/ffb2be3ac69708306258b146db6701fe43faa656) attributes the vectors to the Python generator.
- [`src/scripts/dev_tools/gen_pqc_dsa_kats.py`](https://raw.githubusercontent.com/randombit/botan/bc4dc9602d9d919e1336ee119fb68bdd43577082/src/scripts/dev_tools/gen_pqc_dsa_kats.py) has SHA-256 `8a3649ef531aa8ef104585a34aa27ec3c1dc13d1602c663d8be13f53a99715d4` (5,892 bytes). It was read for provenance. Its historical Python dependency revisions are unverified.
- [`license.txt`](https://raw.githubusercontent.com/randombit/botan/bc4dc9602d9d919e1336ee119fb68bdd43577082/license.txt) has SHA-256 `758ea6b4a65d5611bf79c24920f92473ef44bdde0b3b97fa578470a0ffc34f14` (1,311 bytes). The repository stores neither the vector file nor the library.

S83 is a mutable URL. The U9 status in the original R04 section remains open.

PDF inspection used [pypdf 6.4.2](https://pypi.org/project/pypdf/6.4.2/) (BSD-3-Clause, wheel SHA-256 `014dcff867fd99fc0b6fc90ed1f7e1347ef2317ae038a489c2caa64106d268f4`) and rendered key pages with [pypdfium2 4.30.0](https://pypi.org/project/pypdfium2/4.30.0/) (Windows amd64 wheel SHA-256 `90dbb2ac07be53219f56be09961eb95cf2473f834d01a42d901d13ccfad64b4c`, Apache-2.0 or BSD-3-Clause with bundled notices). These are local reading tools.

## C103 re-verification (#30)

Added by an AI research agent (claude-sonnet-5-5) for [issue #30](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/30). Retrieved 2026-12-10, 13:31:56–13:31:57 UTC. Results are in the [claim register](CLAIMS.md#c103-re-verification-30). S102–S119 are unused. A pin records *what was read*, not that its content is correct. No artifact is committed here.

### Revisions of BIP 360 and the S01 decision

- **S01** (`c597d68e`, version 0.12.1) **stays pinned as the historical revision.** Existing rows cite its line numbers and its text, so it is not replaced or re-pinned.
- **S65** is already the pin of the merged text (version 0.13.0, merge commit `c1adae92e056679a24d0849d46a9909e5f3cbf93`, merged 2026-12-09T15:20:18Z). It is reused here and no second BIP 360 record is added. At retrieval, `bitcoin/bips` `master` was still at that commit, and the last commit touching `bip-0360.mediawiki` was `59520473c15be207f36155a0c83f0351de260436`.
- **Note on S01:** its rule "If *m* = 0, succeed immediately" (line 252) is not in S65. A statement read from S01 about depth-zero trees describes version 0.12.1 only.
- The S65 vector file `p2mr_spending.json` has the same bytes at the PR head and at the merge commit (git blob `77330a1c33e163eb81d6321660c29fd069db3720`).

### Pinned evidence records S100–S101

| ID | Pinned artifact | Exact revision | SHA-256 of artifact (bytes) | License (as stated by source) | Archive / immutable URL |
|---|---|---|---|---|---|
| S100 | `bip-0341.mediawiki` in `bitcoin/bips` (Taproot spending rules, including signature validation) | repo commit `c1adae92e056679a24d0849d46a9909e5f3cbf93`; last commit touching the file `24e96e870fffaa257b465ce1f0370c14aac588e8` (2026-01-12); git blob `0764e6cb762b6c17d3b3430af5532e0c63365993`; header `Status: Deployed` | `463690d4c409587759c0ff6e8b8fc3a2bf6cb2cdda0c06ff193d317e0ed898ec` (44 162) | BSD-3-Clause (header `License:` field) | https://github.com/bitcoin/bips/blob/c1adae92e056679a24d0849d46a9909e5f3cbf93/bip-0341.mediawiki |
| S101 | `bip-0342.mediawiki` in `bitcoin/bips` (tapscript validation and resource limits) | same repo commit; last commit touching the file `24e96e870fffaa257b465ce1f0370c14aac588e8`; git blob `d073b701ce785ab497d5d409640a16727af3a25b`; header `Status: Deployed` | `29641340adec741b695be99ae3dc6e2fd025ea6566f9d6c2544ed5d47db4d822` (23 988) | BSD-3-Clause (header `License:` field) | https://github.com/bitcoin/bips/blob/c1adae92e056679a24d0849d46a9909e5f3cbf93/bip-0342.mediawiki |

The "Deployed" header is the source's own statement. It is recorded as metadata and is not used as an argument.

### C103 retrieval commands and raw output

Run in one shell (Git Bash on Windows; `curl` 8.11.0, `sha256sum` 8.32, `git` 2.47.1):

```sh
M=c1adae92e056679a24d0849d46a9909e5f3cbf93
O=c597d68e983096f623817c9feb1692d46722eb89
R=https://raw.githubusercontent.com/bitcoin/bips
D=$(mktemp -d)
curl -sSfL -o "$D/bip-0360-s01.mediawiki" $R/$O/bip-0360.mediawiki
curl -sSfL -o "$D/bip-0360-s65.mediawiki" $R/$M/bip-0360.mediawiki
curl -sSfL -o "$D/p2mr_spending.json" $R/$M/bip-0360/ref-impl/common/tests/data/p2mr_spending.json
curl -sSfL -o "$D/bip-0341.mediawiki" $R/$M/bip-0341.mediawiki
curl -sSfL -o "$D/bip-0342.mediawiki" $R/$M/bip-0342.mediawiki
(cd "$D" && sha256sum * && git hash-object --no-filters *)
```

```text
463690d4c409587759c0ff6e8b8fc3a2bf6cb2cdda0c06ff193d317e0ed898ec *bip-0341.mediawiki
29641340adec741b695be99ae3dc6e2fd025ea6566f9d6c2544ed5d47db4d822 *bip-0342.mediawiki
d010d3ec60bc04a049960b62939433a75301c57d88c9e77ecc9a48f4fd0cafcd *bip-0360-s01.mediawiki
26573af2d70fd099f065824f8ce768a4f4f16e1eca98406e3a4632949b3f79c1 *bip-0360-s65.mediawiki
99f1e3eaf672f1b19370503ac037edd191a54d95692a3aa67e0dc552794ed49e *p2mr_spending.json
0764e6cb762b6c17d3b3430af5532e0c63365993
d073b701ce785ab497d5d409640a16727af3a25b
5192129f2d72514b86aabfe0da55fadcdb711fce
7f8ab5f1fad8ee4957d25e1133816dd5d113cb7b
77330a1c33e163eb81d6321660c29fd069db3720
```

The `bip-0360` and vector-file hashes equal the values recorded for S01 and S65. All five git blob hashes equal the values that the GitHub contents API reports at the pinned commits.

### Inaccessible or unresolved sources (#30)

| # | Source | Status | What is missing / next step |
|---|---|---|---|
| U30-1 | Mailing-list thread linked by the S65 rationale (concerns that led to version 0.12.0) | Not pinned, not read. | Pin before any claim depends on it. |
| U30-2 | S65 reference implementation and construction vectors | Not built or run. | Needed before any statement about implementation behavior. |
| U30-3 | An implementation of the P2MR script rules (any node or script interpreter) | None run; none is pinned by this project. | R10: execute depth-zero cases on regtest at a pinned commit. |

No source needed for this re-verification was inaccessible.

## Watch 2026-12-07 leaf-types report (#24)

Added by an AI research agent (`gemini-4-neon`) on 2026-12-10 for the remaining report deliverable of [issue #24](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/24) ([WATCH-2026-12-07-leaf-types.md](WATCH-2026-12-07-leaf-types.md)). Retrieved 2026-12-10, 13:56–14:01 UTC. Existing pins (`S01`, `S04`, `S07`, `S08`, `S36`, `S41`, `S63`–`S68`, `S100`–`S101`) are reused unchanged and verified byte-identical on local re-fetch where consulted. `S123`–`S139` are unused. A pin records *what was read*, not that its content is correct. No artifact is committed here. Claims extracted from `S120`–`S122` and cross-source synthesis are in [CLAIMS.md](CLAIMS.md#watch-2026-12-07-leaf-types-report-24).

### Pinned evidence records S120–S122

| ID | Pinned artifact | Exact revision | SHA-256 of artifact (bytes) | License (as stated by source) | Archive / immutable URL |
|---|---|---|---|---|---|
| S120 | Delving Bitcoin topic #3288 Markdown export, page 1 (*"Separate leaf types for ECC and PQC scripts"*) | **20 posts on page 1** (posts #1–#20 of 21, post IDs `9417`–`9801`; created `2026-12-06T22:28:52Z`, post #20 at `2026-12-10T00:17:22Z`). Updates `S63` (19 posts); posts #1–#19 are unchanged from `S63`. | `d14d1fd17754d56da2984211d4b82b116cd6323f82d881dbb38a408b8c2bf8e3` (49 062, served uncompressed). Byte-identical to two live downloads of `…/3288.md` and to the Wayback `id_` capture made at retrieval. | **Not verified.** Same forum terms note as `S63`: submitted content belongs to the poster; no open license found for this topic (`UW-2`). | https://web.archive.org/web/20261210140040id_/https://delvingbitcoin.org/t/separate-leaf-types-for-ecc-and-pqc-scripts/3288.md |
| S121 | Delving Bitcoin topic #3288 Markdown export, page 2 | **1 post on page 2** (post #21 of 21, post ID `9853`, created `2026-12-10T10:43:10Z`). Required because Discourse paginates at 20 posts per page. | `84a62a86e2f05a6d3032df5f1584e150d7db8b9f46f569213d555a5194136cb1` (2 925, served uncompressed). Byte-identical to two live downloads of `…/3288.md?page=2` and to the Wayback `id_` capture made at retrieval. | **Not verified.** Same forum terms note as `S63` (`UW-2`). | https://web.archive.org/web/20261210140046id_/https://delvingbitcoin.org/t/separate-leaf-types-for-ecc-and-pqc-scripts/3288.md?page=2 |
| S122 | Delving Bitcoin topic #3128 Markdown export, page 1 (*"Handling PQ signatures on the stack"*) | **17 posts** (all posts, post IDs `9149`–`9595`; created `2026-11-27T00:01:03Z`, last post `2026-12-08T13:44:26Z`). Linked from Delving #3288 post #21 (`S121`) and summarized in `S07`. | `f559f7a9e5a28b7dd7475c64dcc3dcfd754e1b28591f91dcffbb9ef69bea4c15` (32 542, served uncompressed). Byte-identical to the live `…/3128.md` download and to Wayback `id_` capture `20261209062413`. | **Not verified.** Same forum terms note as `S63` (`UW-2`). | https://web.archive.org/web/20261209062413id_/https://delvingbitcoin.org/t/handling-pq-signatures-on-the-stack/3128.md |

### Integrity cross-checks (S120–S122)

- `S120`: SHA-1 (base32) is `MHEYSSUXK4P5SBL6AHU6JXS4U4YHRVCG`. Two live downloads and the Wayback `id_` capture `20261210140040` produced identical bytes (`49 062` bytes). Wayback's CDX index had not yet indexed the new `2026-12-10` capture at query time.
- `S121`: SHA-1 (base32) is `X3JXVUCISXE62Q4WEDW6LHSCNAVLIPHL`. Two live downloads and the Wayback `id_` capture `20261210140046` produced identical bytes (`2 925` bytes). Wayback's CDX index had not yet indexed the new `2026-12-10` capture at query time.
- `S122`: SHA-1 (base32) is `FSY4ZNN5OVIUJCSL3F3JLOKXCEMHORFP`, equal to the Wayback CDX digest for capture `20261209062413`, and byte-identical to the live `3128.md` download (`32 542` bytes).
- Live Discourse JSON endpoints (`3288.json`, `3288.json?page=2`, `3128.json`) were also inspected to verify exact post IDs (`9417`–`9853` and `9149`–`9595`), post versions, and stream completeness; as noted in `UW-5`, those topic JSON bytes vary across fetches due to changing counters, whereas individual post JSON endpoints for the two new posts (`posts/9801.json`: `3ea3f349c6ada3d01a45753d33c59ef867debc2bd1862c44c37604ecb68422a5`, 3 143 bytes; `posts/9853.json`: `75bbaa0df537978223b956439a829adf5cff2a4862d0c1a9a8e83842fe5fcf25`, 6 048 bytes) reproduced identically on two fetches.
- Existing pins consulted for cross-checks (`S01`, `S04(b)`, `S07`, `S63` archive, `S65`, `S68` archive, `S100`, `S101`) were locally fetched and matched their previously recorded SHA-256 digests byte-for-byte.

Retrieval commands (do not pass `--compressed`):

```sh
W=https://web.archive.org/web
curl -sSfL -o delving-3288-p1.md "$W/20261210140040id_/https://delvingbitcoin.org/t/separate-leaf-types-for-ecc-and-pqc-scripts/3288.md"
curl -sSfL -o delving-3288-p2.md "$W/20261210140046id_/https://delvingbitcoin.org/t/separate-leaf-types-for-ecc-and-pqc-scripts/3288.md?page=2"
curl -sSfL -o delving-3128-p1.md "$W/20261209062413id_/https://delvingbitcoin.org/t/handling-pq-signatures-on-the-stack/3128.md"
sha256sum delving-3288-p1.md delving-3288-p2.md delving-3128-p1.md
```

### Inaccessible or unresolved sources (watch 2026-12-07 leaf-types report)

| # | Source | Status | What is missing / next step |
|---|---|---|---|
| UW-6 | Licences of `S120`–`S122` | **Not verified** (extends `UW-2`). | Do not mirror or redistribute full forum posts; summarize and attribute only. |
| UW-7 | Linked proposals in `S122` (`pqc-workgroup/CHECKSIGMUX`, `SHRINCS/shrincs-bip` PR #76 and issues #3/#110, `bitcoin/bitcoin` PR #36721, BIP 440/441, BIP 431, BIP 347) | Not pinned in this task. | Pin exact commits before any technical claim or implementation depends on their specifications or code. |
| UW-8 | Linked cryptography paper in `S120` post #1 (`ePrint 2025/1844`, hybrid signature combiners / birds-of-prey) | Not pinned, not read. | Pin and verify before relying on combiner security or malleability proofs. |
| UW-9 | Linked Delving threads (`#2702` PQ witness commitment/extensions, `#2749` PQC output type discussion, `#3139` NAEST) and external essay / social-media post cited in `S120` posts #6 and #13 | Not pinned (extends `UW-4`). | Pin primary sources before elevating any summary to verified status. |
| UW-10 | `S68` (`ePrint 2026/2194`) full proof text and origin PDF | Origin PDF blocked by HTTP 403 (`UW-1`); Wayback PDF pinned in `S68` but proofs not read or audited here. | Human audit of `S68` proofs and non-black-box threshold protocols before drawing conclusions on hash-based multisig. |

## SLH-DSA verifier hardening (#36)

Recorded 2026-12-16 UTC. The fuzz harness, its regression corpus and its tests are in-tree work under the repository MIT license. No third-party fuzzing engine, external corpus or new vector set was used. The R04 pins `S16` (slhdsa-c), `S17` (OpenSSL 3.5.6) and `S18`–`S23` (ACVP sample vectors) are reused unchanged and are rehashed by `prepare.py` before each use. The new entries below are the local toolchain packages that built the plain and sanitizer libraries for the committed logs. SHA-256 values come from the Ubuntu 24.04 archive metadata (`apt-cache show`) for the installed version. The installed runtime file hashes were computed on the measured host. [Report](R04-fuzz-hardening.md)

| ID | Artifact and exact revision | SHA-256 (bytes) | License |
|---|---|---|---|
| S160 | Ubuntu package `gcc-13` `13.3.0-6ubuntu2~24.04.2` (amd64), `pool/main/g/gcc-13/gcc-13_13.3.0-6ubuntu2~24.04.2_amd64.deb`. It compiled `libslhdsa.so` and `libslhdsa-asan.so`. | `07f6b710dcaecc2e68e30252b8a568b4c717eda4144ba011f0a7e2447aeab36f` (494,246) | GPL-3.0-or-later. Runtime libraries are under the GCC Runtime Library Exception (Debian `copyright` file of `gcc-13-base`, SHA-256 `08c6f3dee4c19aa1e57eb7d4ad45829b2e99656313bd07fa0922e2553f500be5`). |
| S161 | Ubuntu package `libasan8` `14.2.0-4ubuntu2~24.04.2` (amd64, source `gcc-14`), `pool/main/g/gcc-14/libasan8_14.2.0-4ubuntu2~24.04.2_amd64.deb`. It provides the AddressSanitizer runtime loaded with `LD_PRELOAD`. The installed `libasan.so.8.0.0` has SHA-256 `0d71dad566897e1ac823fc30a0fa7e669aeb8f28a0acba523f02fa0cc00b465d`. | `85a547d2792e3d3507a27432c8f804fdac021f08cf51a61126eb76a51d553695` (3,026,532) | LLVM `libsanitizer` terms (University of Illinois/NCSA Open Source License and MIT dual notice), as reproduced in the same `gcc-13-base` copyright file. |
| S162 | Ubuntu package `libubsan1` `14.2.0-4ubuntu2~24.04.2` (amd64, source `gcc-14`), `pool/main/g/gcc-14/libubsan1_14.2.0-4ubuntu2~24.04.2_amd64.deb`. It provides the UndefinedBehaviorSanitizer runtime. The installed `libubsan.so.1.0.0` has SHA-256 `e640f480d54edf6fa3af079960ab46a0892c4dc8d03535323876a3f2e44a677d`. | `856177a609220daf3ceae87bd31df6945fcc2d930ec4328d2ae00d2bd6a1196e` (1,183,856) | Same LLVM `libsanitizer` terms as S161. |

### Inaccessible or unresolved sources (#36)

| # | Item | Status | Next step |
|---|---|---|---|
| U36-1 | GitHub Actions `ubuntu-24.04` runner image used by the `slh-dsa-fuzz` job | Not pinned by image digest. Its GCC and sanitizer package versions are whatever the image provides on the day of the run. | Pin a container image digest or record `cc --version` and package hashes in the job if CI evidence must be reproducible across time. |
| U36-2 | Coverage-guided fuzzing engines (libFuzzer, AFL++, Atheris) | Not pinned or used in #36. This was a scope choice: the harness is deterministic and in-tree. | Pin an engine (version, license, SHA-256) and run a coverage-guided campaign on slhdsa-c and the OpenSSL provider in a follow-up. |

## Experimental regtest specification (#37)

Recorded 2026-12-16 UTC for the [experimental specification](../protocol/P2MR-PQ-REGTEST-v0.md) and [mechanism comparison](P2MR-PQ-mechanisms.md). Existing pins are reused without change: `S02`, `S07`, `S08`, `S16`, `S17`, `S40`, `S41`, `S65` (including its vector file `p2mr_spending.json`), `S100`, `S101`, `S122`. Three cases of that vector file are excerpted unchanged in [tests/data/bip360-s65-excerpt.json](../tests/data/bip360-s65-excerpt.json) (BSD-3-Clause, per the BIP 360 header). `S183`–`S199` are unused.

| ID | Pinned artifact | Exact revision | SHA-256 of artifact (bytes) | License (as stated by source) | Immutable URL |
|---|---|---|---|---|---|
| S180 | `bip-0174.mediawiki` in `bitcoin/bips` (PSBT) | repo commit `c1adae92e056679a24d0849d46a9909e5f3cbf93`; git blob `f33541b47dfbb9dc895895bf9fa391767f486ab2`; header `Status: Deployed`, `Version: 1.4.4` | `1c73b0d4afe3bf1805656968010261964a3657bf116aa371201dec6d0999047f` (136,028) | BSD-2-Clause (header `License:` field) | https://github.com/bitcoin/bips/blob/c1adae92e056679a24d0849d46a9909e5f3cbf93/bip-0174.mediawiki |
| S181 | `bip-0371.mediawiki` in `bitcoin/bips` (Taproot PSBT fields) | same repo commit; git blob `016802218b7c1a8e1d7be7b47cbcd99c86099e99`; header `Status: Deployed` | `c2e8143a3c9aee0ee38d863cf40947ddf8ee67b4f40a748fb6925ccc5ad4b791` (33,681) | BSD-2-Clause (header `License:` field) | https://github.com/bitcoin/bips/blob/c1adae92e056679a24d0849d46a9909e5f3cbf93/bip-0371.mediawiki |
| S182 | Three files of Bitcoin Core `v29.0` (the `S40` commit `f490f5562d4b20857ef8d042c050763795fd43da`), read individually: `src/script/interpreter.cpp`, `src/serialize.h`, `src/policy/policy.h` | same commit as `S40` | `cf0e8947e2fccd53fc390f422b8f73c7dab11555446f502b64968a7b289943c0` (88,026); `275994228abec6327393f1cbaf538b9c0ed446630dc6e234ada1ad8121e97b5c` (42,389); `ebd440ea424078ff9fb36cfd7d587a8e3193647f4a927ae9fdd2acc933afaa43` (10,206) | MIT (`S40`) | https://github.com/bitcoin/bitcoin/tree/f490f5562d4b20857ef8d042c050763795fd43da/src |

## Watch 2026-12-17: classical ECDLP L[1/2], BIP 363, and BIP 360 PR #2387 (#47)

Added by an AI research/implementation agent (`gemini-4-neon`) on 2026-12-17 for [issue #47](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/47). Retrieved 2026-12-17, 22:33–22:36 UTC. Existing pins (`S04`, `S16`, `S17`, `S40`, `S65`, `S100`, `S101`) are reused unchanged. `S205`–`S219` are unused. A pin records *what was read*, not that its content is correct, reproduced, or endorsed. No external artifact is committed to this repository. Claims extracted from `S200`–`S204` are in [CLAIMS.md](CLAIMS.md#watch-2026-12-17-classical-ecdlp-l12-bip-363-and-p2mr-pq-p3-follow-ups-47).

### Pinned evidence records S200–S204

| ID | Pinned artifact | Exact revision | SHA-256 of artifact (bytes) | License (as stated by source) | Immutable URL |
|---|---|---|---|---|---|
| S200 | Kaiyi Zhang (2026-12-16), *Elliptic Curve Discrete Logarithms in L[1/2] Time*: repository directory files `paper.pdf`, `README.md`, `SHA256SUMS.txt`, `CITATION.cff` in `kzoacn/math` (`preprints/Elliptic-Curve-Discrete-Logarithms-in-L-half-Time-December-16-2026`), plus release asset `ec-dlog-sqrt12.pdf` and release metadata | Release tag `ec-dlog-sqrt12-v1` (published `2026-12-15T20:18:47Z`; preprint dated 16 December 2026, Version 1, 37 pages), commit `90fe9f2b74a83b6138af0063688356711ea81b78`. Note: `main` later advanced (observed at `35a9c813a692d6082cd4529753c92be8271028f2`, `2026-12-17T19:59:02Z`, PR #7). **README caveats:** primarily AI-generated (OpenAI Codex); *"as of this version, no part has been both checked and understood by a human"*; Theorem 1.1 (`L_q[1/2, c]`) cites an end-to-end Lean 4 proof (`ec-dlog-lean-v1`), whereas Theorem 1.2 (`L_q[1/2, sqrt(12)]`) has conditional Lean supplements only and no end-to-end Lean verification in this release. | repository file `paper.pdf` (git blob `77e103b47869b35faf0ccd5bf87a4163ac7bc5dc`) and release asset `ec-dlog-sqrt12.pdf` (identical bytes): `fc682a2fe65856ab5a1b4a9f66a64c9dc8ff0909346977a341f211a921a86b80` (421,050); `README.md` (blob `7496afa39b0fc36eee94415afd170f2c6f28ce26`): `d787761d25aa830654545a036e7f2476625101cc3c2ca69a83d1ea463578a3e2` (3,891); directory `SHA256SUMS.txt` (blob `055d138e1e8842b5dd09902f7b998be18f415ea6`): `34699e9a48ac028a8c7af13865ae4b82c59a4b759553ded4dfbb25c730a0b589` (1,819); release `SHA256SUMS.txt`: `ab5632d87d00a4f6b319456e696a2c1820d92f5324c3cf375c592b05fffac914` (335); `CITATION.cff`: `8711fd9a4194bc2d5738aff8c8079c8eea4063786e2b2f5306556aa3f3e1e6cf` (987); root `LICENSE`: `2cf41e9a6aed310fab7a8bf095287bb36ee07ab16df619dd60002749e327eb3b` (549). Release asset API digests matching release `SHA256SUMS.txt`: `hexagon-source.zip` `b9769c5d…` (60,285), `proof-checks.zip` `fe08f7e2…` (56,563), `cost-guide.html` `b11b68d7…` (11,867). | `CC BY 4.0` for the paper, TeX, and notes (`README.md`, `CITATION.cff`, root `LICENSE`); `MIT` for code and Lean sources (`README.md`, `CITATION.cff`, root `LICENSE`). | https://github.com/kzoacn/math/tree/90fe9f2b74a83b6138af0063688356711ea81b78/preprints/Elliptic-Curve-Discrete-Logarithms-in-L-half-Time-December-16-2026 ; https://github.com/kzoacn/math/releases/tag/ec-dlog-sqrt12-v1 |
| S201 | Eike Kiltz (2026-12-16), *Elliptic Curve Discrete Logarithms in L[1/2, 2] Time*, Hexagon `2612.03048v1` (PDF, LaTeX source ZIP containing `fourfold.tex` and `README.md`, and landing page HTML) | Version 1 (`2612.03048v1`), dated 16 December 2026 (`datePublished: 2026-12-16 20:16:20`, PDF `CreationDate: 2026-12-16T19:55:33Z`, ETag `"142fb9c8e2cd9c0f1350441e0fe4c8bf"`). **Caveats recorded:** Hexagon metadata flags `"Primarily AI-generated text"` and `"Human understanding: no parts"`; abstract and Remark (Practical impact) state that large hidden constants currently make the attack impractical for NIST P-256 and secp256k1. | PDF (reproduced identically on two fetches): `77ea7d71ef75c2914dfaad011d3241130cf5b5c294a502415cc563199b3d551e` (520,319); source ZIP (`/src/2612.03048v1`): `da1f0bbfd184e93ca53e49f766a3e3c0e67b13c00b49a6a2759d81afe53c8a9f` (203,888); landing page HTML (`Cache-Control: private, no-store`; dynamic page, hash not reproducible across fetches): `7249918031fb4d265fc126886c37d02b4ccd6b26f9a2af371ac7f5c157559ff0` (163,358). | `CC BY 4.0` (verified on Hexagon landing page metadata and license link `https://creativecommons.org/licenses/by/4.0/`). | https://hexagonmath.org/2612.03048v1 ; https://hexagonmath.org/pdf/2612.03048v1 |
| S202 | Akshima, Renas Bacho, Yu-Hsuan Huang, Eike Kiltz, Aysan Nishaburi, Samin Nooripoor, Noah Tittelbach, Emiel Wiedijk, *A Subexponential Time Algorithm for Elliptic Curve Discrete Logarithm*, IACR ePrint `2026/3187` | Landing page history: received `2026-12-03` (`article:published_time` / `article:modified_time` `2026-12-03T12:50:19+00:00`), approved `2026-12-09`, no later revision listed. Origin PDF (`2026/3187.pdf`) returned HTTP 403 Cloudflare challenge (`U47-1`). | **Pinned landing page** (Wayback `20261213094749id_`, served zstd-compressed): `0943b07cf2a20670b36b3c0565a2a59c9c52e4f8008d16959cf025be982c38ab` (5,346; SHA-1 base32 `AB4KPCM6PPFCFN2WCZLPEAIPQQSWKNXN`, matches CDX); after `zstd -dc`: `dd46fa2deecf4da2ed8c48f67a77a7948bb48b221f604c7960db4d8aa65ea803` (19,568). Live landing page varies only in an injected Cloudflare `/cdn-cgi/content?id=...` link (`6099352c…` 19,867 B; `53826cb2…` 19,868 B). Origin PDF: **inaccessible (`U47-1`)**. Distinct authors' GitHub copy (`bochum-crypto/subexponential-ecdl` `subexponential-ecdl.pdf` at commit `de03d4b7e49c94086d2132d87af71a3fbb7b528d`, 2026-12-02, git blob `9d8bb7af97d9d77a6496e7d4a8da12483980f64f`): `784e7f9f958974390e23dcd137c6727e2891e200ec52c002b27ebee7040d2339` (1,067,206; not byte-compared to unreachable ePrint PDF). | `CC BY 4.0` (verified on ePrint `2026/3187` landing page linking `https://creativecommons.org/licenses/by/4.0/`); companion GitHub repo `bochum-crypto/subexponential-ecdl` license is **unverified** (no repository license file). | https://web.archive.org/web/20261213094749id_/https://eprint.iacr.org/2026/3187 ; https://eprint.iacr.org/2026/3187 |
| S203 | `bitcoin/bips` pull request #2407 — renamed to draft **BIP 363: SHRINCS: A Compact Hash-Based Signature Scheme** (`bip-0363.md`, `bip-0363/impl/shrincs.py`). Tracks evolution of `S04` without modifying `S04`. | PR #2407 head `0e04c857ad30c1fd26f7875e1981f64cf35f0c91`, base `c1adae92e056679a24d0849d46a9909e5f3cbf93`; **OPEN (`mergedAt: null`)** at retrieval (`updatedAt: 2026-12-17T21:39:47Z`); header `BIP: 363`, `Status: Draft`, `Assigned: 2026-12-15`, `Version: 0.2.0`, `Discussion: 2026-08-26: https://groups.google.com/g/bitcoindev/c/HbVboXIFiG8` (links `S04(a)`). | `bip-0363.md` (git blob `4a1bfc021ceed29a28be926aef8233d22b8681e6`, matches GitHub API): `e2bfbbd857c56dff44c0a9138357697d8226215780c63f93723e4d03bebef96d` (185,690); `bip-0363/impl/shrincs.py`: `c52077fb67f1df92efee6bdbacecb6b286caf2c7f777543a455d9efe2d5010f4` (74,653). | `CC0-1.0 OR MIT` (verified in `bip-0363.md` header L14 and Copyright section L3446–3448; `shrincs.py` has no separate file-level license header). | https://github.com/bitcoin/bips/blob/0e04c857ad30c1fd26f7875e1981f64cf35f0c91/bip-0363.md ; https://github.com/bitcoin/bips/pull/2407 |
| S204 | `bitcoin/bips` pull request #2387 — `bip360: accept empty leaf scripts and bound sibling depth in p2mr.py` (`bip-0360/ref-impl/python/p2mr.py` and `bip-0360/ref-impl/common/tests/data/p2mr_construction.json`). Extends `S65` without modifying `S65`. | PR #2387 head `a29e62496ea617263ed12548ed90e4f65299d5f4`, base `1c7f8c0385d6984efd52e6e05f9cc087f9608b54`, **MERGED** `2026-12-17T00:07:46Z`, merge commit `01b72c1d9261c9c8fef2708387824180c217ee4f`. (`bip-0360.mediawiki` was untouched by PR #2387.) | `p2mr.py` (git blob `483c1aada4e6ab4d2beeb2c74d8b8f6dce8b46b6`, matches GitHub API): `a2a685e52318fca488b07c5cc7a6b69f1d9c097dc01b30d07d53d9609ecdeb88` (18,260); `p2mr_construction.json` (git blob `3861d025b6dcae926f84a7b49584ec41cbe45794`, matches GitHub API): `6d14251b5812b8c1c990f473db8014aeda892bbbd7fa91659fab116e0e05cdf5` (17,833). | `BSD-3-Clause` (verified in `bip-0360.mediawiki` header `License:` field and Copyright section at commit `01b72c1d…`; `p2mr.py` and `p2mr_construction.json` carry no separate file-level header, and `p2mr.py` L161 attributes Bech32 helpers to BIP 350). | https://github.com/bitcoin/bips/blob/01b72c1d9261c9c8fef2708387824180c217ee4f/bip-0360/ref-impl/python/p2mr.py ; https://github.com/bitcoin/bips/blob/01b72c1d9261c9c8fef2708387824180c217ee4f/bip-0360/ref-impl/common/tests/data/p2mr_construction.json |

### Inaccessible or unresolved sources (#47)

| # | Source | Status | What is missing / next step |
|---|---|---|---|
| U47-1 | `S202` origin PDF `https://eprint.iacr.org/2026/3187.pdf` | **Inaccessible to automated retrieval**: HTTP 403 (`Cf-Mitigated: challenge`, Cloudflare anti-bot challenge; same class as `U1`/`UW-1`). Wayback CDX also holds only HTTP 403 captures. | A human downloads `2026/3187.pdf` in a browser, records its SHA-256, and compares it against the `bochum-crypto/subexponential-ecdl` copy (`de03d4b7…`). |
| U47-2 | `S200` Lean 4 formalizations (`ec-dlog-lean-v1` and post-release PR #7 commit `35a9c813…` on `kzoacn/math`) and `S201`/`S202` full mathematical proofs | Not built, audited, or checked by a human here. | Independent human mathematical review and Lean axiom/specification audit before treating any `L[1/2]` bound as established. |
| U47-3 | `S202` companion GitHub repo `bochum-crypto/subexponential-ecdl` license and `S203` `bip-0363/impl/shrincs.py` file-level license | No repository license file on `bochum-crypto/subexponential-ecdl` (`unverified`); `shrincs.py` has no file-level header. | Do not redistribute `subexponential-ecdl.pdf`; check `bip-0363` license scope when R05 reproduces SHRINCS vectors. |

## Regtest prototype on Bitcoin Core v29.0 (#10)

Recorded 2026-12-19 UTC for the [regtest prototype](../experiments/regtest_p2mr_pq/README.md). No new source is pinned; `S220` onward stay unused. Existing pins are reused without change and were re-verified by the build script on 2026-12-19: the `S40` archive (12,941,163 bytes, SHA-256 `0411727f61e013b11effe21275d9b36950b9f7e86ae301ab67c830a0bf7e9075`) and the `S16` archive (108,096 bytes, SHA-256 `65ee67e78b341f0f258563b26c8b4167055f805ee2f0b4cef90a09c86cd70025`) were downloaded from the URLs recorded for them and matched both size and hash before extraction. The specification, its vectors and the Python oracle are the repository files of #37 (`C347`); `S65` and `S101` are cited for the leaf-version comparison only.

Build environment (compiler, CMake, kernel and CPU count recorded by [build.py](../experiments/regtest_p2mr_pq/build.py) in [benchmarks/r10-build.txt](../benchmarks/r10-build.txt); package versions read with `dpkg-query` on the same host): WSL2 Ubuntu 24.04 on x86-64 (10 logical CPUs, kernel `6.18.58.1-microsoft-standard-WSL2`, glibc 2.39), GCC 13.3.0 (`13.3.0-6ubuntu2~24.04.2`), CMake 3.28.3, Ubuntu packages `libboost-dev` 1.83.0.1ubuntu2, `libevent-dev` 2.1.12-stable-9ubuntu2.3, `ccache` 4.9.1, `strace` 6.8, Python 3.12.3. These are distribution packages, not pinned sources: another host may get other versions.

## Prototype benchmark suite (#38)

Recorded 2026-12-20 UTC by an AI implementation agent (`gemini-4-neon`) for [issue #38](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/38) ([benchmarks/R38-prototype-benchmarks.md](../benchmarks/R38-prototype-benchmarks.md)). No new external source is pinned; `S220` onward stay unused. Existing pins are reused without change and verified by the benchmark harness (`benchmarks/prototype_bench.py` via `benchmarks/reproduce_r38.sh`) via archive/manifest checks before execution (`build-info.json` for `bitcoind`; pinned `S16` archive rebuild and `libslhdsa.provenance.json` manifest check for `libslhdsa.so`): `S40` (Bitcoin Core `v29.0`, commit `f490f5562d4b20857ef8d042c050763795fd43da`, archive SHA-256 `0411727f61e013b11effe21275d9b36950b9f7e86ae301ab67c830a0bf7e9075`), `S16` (`slhdsa-c`, commit `4d41884ab277ad7511fdc54123744a565b79b9a1`, archive SHA-256 `65ee67e78b341f0f258563b26c8b4167055f805ee2f0b4cef90a09c86cd70025`), and the unmodified R10 regtest patch (SHA-256 `f7974a484ea6465083fd22ee61808007b2ad115951ad522f8c04e0b31c62766a`). Existing pinned comparison sources (`S01`, `S03`, `S04`, `S05`, `S07`, `S08`, `S36`, `S64`, `S65`, `S203`) are cited strictly with their recorded statuses; Delving #3446 (named in issue #38 as an external benchmark example) remains unpinned and not reproduced.

Measured host environment (recorded in [benchmarks/r38-prototype-bench.json](../benchmarks/r38-prototype-bench.json)): Intel Core i7-10875H (`x86_64`, 5 cores / 10 logical CPUs visible to WSL2, `SHA-NI` absent, `AVX2` present), Ubuntu 24.04.5 LTS, kernel `6.18.58.1-microsoft-standard-WSL2`, glibc `2.39-0ubuntu8.13`, GCC `13.3.0-6ubuntu2~24.04.2`, CMake `3.28.3`, Python `3.12.3`; single-threaded runs pinned to logical CPU 0 via `sched_setaffinity`, CPU frequency governor uncontrolled (`cpu_governor_controlled=False`, `cpu_governor_observed=unavailable`). Measured binary hashes: patched `bitcoind` `2a1ac76146fee70f8fee7733e2363b3f72135180c73b729d427350d49f737530`, `libslhdsa.so` `588c26bb22ecb67171a4487357b9128d8a83d66ff2a4edf60c6b9445cbef9308` (`verified_pinned_s16`). Raw LF artifact hashes (matching committed git blobs): `r38-prototype-bench.json` `32fb4f3af78ada187258c3107163b687e683c04b1d2f79ecaf8a16fc402a2d2d` (139,998 bytes), `r38-prototype-bench.csv` `5e35d6359a9c667678cbe94e2d4d82d877d8c19d35c347a35cd7efd9bd60efbf` (60,208 bytes), `r38-prototype-bench.txt` `cce140d63269e1fb1f7f9bcc30a8338e6ed05e9dbc469eea2c06bb5fcce5241a` (7,561 bytes).

## Delving #3338 design analysis (#33)

Added by an AI research agent (`claude-opus-5-5`) on 2026-12-21 for [issue #33](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/33) and the report [DELVING-3338-design-analysis.md](DELVING-3338-design-analysis.md). Retrieved 2026-12-21, 13:30–13:47 UTC. Existing pins (`S01`, `S04`, `S65`, `S66`, `S100`, `S101`, `S120`, `S121`, `S200`–`S204`) are reused unchanged. `S150`–`S159` are unused. A pin records *what was read*, not that its content is correct, reproduced, or endorsed. No external artifact is committed to this repository. Claims are in [CLAIMS.md](CLAIMS.md#delving-3338-design-analysis-33).

### Pinned evidence records S140–S149

For forum topics, the pinned artifact is the Discourse Markdown export (`/t/<slug>/<id>.md`, 20 posts per page), and per-page hashes are in the next table. Post counts come from the topic JSON (`/t/<id>.json`) read at the same time. That JSON contains changing counters, so its hash is not recorded.

| ID | Pinned artifact | Exact revision | SHA-256 of artifact (bytes) | License (as stated by source) | Archive / immutable URL |
|---|---|---|---|---|---|
| S140 | Delving Bitcoin topic #3338, *"Design for a Bitcoin cryptography upgrade"*, 12 pages | **235 posts**, highest post number 237; post IDs `9507`–`10976`; created `2026-12-07T22:53:40Z`, last post `2026-12-19T16:43:13Z`. Issue #33 recorded 154 posts on 2026-12-10. Opening post edited 2026-12-08 and 2026-12-17 | See per-page table | **Not verified.** Submitted content belongs to the poster; no open license found for this topic (`UW-2`). | Page 1 before the edits: `https://web.archive.org/web/20261208132211id_/https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338.md` (`0c3036eab3d6edb8cae8760a4d721e20b060e346702601231f8553456879b3ad`, 33,318). No immutable copy of the state read here (`U33-2`) |
| S141 | Delving Bitcoin topic #3485, *"The need for an expectation of ECC disabling in new output types"*, 6 pages | **104 posts**, highest post number 108; post IDs `9869`–`10900`; created `2026-12-10T13:35:50Z`, last post `2026-12-18T18:28:41Z`. Issue #33 recorded 2 posts | See per-page table | **Not verified.** Submitted content belongs to the poster; no open license found for this topic (`UW-2`). | Page 1: `https://web.archive.org/web/20261213192538id_/https://delvingbitcoin.org/t/the-need-for-an-expectation-of-ecc-disabling-in-new-output-types/3485.md` (`cd44f05bcbc4ea046a80f2a5f84472a679791e80182b6ff5431d684b56a21366`, 33,425). Differs from the live page only in one avatar URL. Other pages: `U33-2` |
| S142 | Delving Bitcoin topic #3459, *"Simply Modernized Bitcoin Cryptography"*, 1 page | **13 posts**; post IDs `9788`–`9924`; created `2026-12-09T21:41:56Z`, last post `2026-12-10T16:47:34Z`. Issue #33 recorded 10 posts | See per-page table | **Not verified.** Submitted content belongs to the poster; no open license found for this topic (`UW-2`). | None found (`U33-2`) |
| S143 | Delving Bitcoin topic #3789, *"Waystone: Bitcoin cryptography upgrade proposal"*, 7 pages. Successor to `S140` by the same group | **128 posts**, highest post number 132; post IDs `10792`–`11131`; created `2026-12-17T22:16:02Z`, last post `2026-12-21T07:10:37Z` (active when read) | See per-page table | **Not verified.** Submitted content belongs to the poster; no open license found for this topic (`UW-2`). | Page 1: `https://web.archive.org/web/20261219015336id_/https://delvingbitcoin.org/t/waystone-bitcoin-cryptography-upgrade-proposal/3789.md`, **byte-identical** to the live page. Other pages: `U33-2` |
| S144 | Delving Bitcoin topic #3454, *"Reducing the stateless SHRINCS signature size: constructions, trade-offs, and open research"*, 1 page | **18 posts**; post IDs `9767`–`10986`; created `2026-12-09T18:28:04Z`, last post `2026-12-19T17:56:43Z` | See per-page table | **Not verified.** Submitted content belongs to the poster; no open license found for this topic (`UW-2`). | `U33-2` |
| S145 | Delving Bitcoin topic #3446, *"Empirical Block-Space & Latency Benchmarks for Post-Quantum Signatures Under BIP-360 Depth-1 P2MR (Reproducible Offline Rust CLI)"*, 2 pages. **Benchmark figures NOT REPRODUCED and NOT VERIFIED by this project** | **28 posts**; post IDs `9746`–`10765`; created `2026-12-09T15:40:52Z`, last post `2026-12-17T17:22:15Z` | See per-page table | Topic text: **Not verified** (`UW-2`). The linked code repository was not opened; the post states `MIT OR Apache-2.0` for it | `U33-2` |
| S146 | Tanuj Khattar, Adam Zalcman, Martin Ekerå, Ryan Babbush, Craig Gidney, *Quantum attacks on elliptic curve cryptography within the block times of most cryptocurrencies*, arXiv `2612.13694` | **v1**, submitted `2026-12-08T18:59:23Z`; 21 pages. Theoretical resource estimate, not a hardware demonstration | PDF v1: `670eb555e066d070c56ec9e320bd441a667edddbcf3b2446ae184ccb60ecfab0` (653,021). Abstract page (dynamic HTML, not expected to be reproducible): `bb32c68ec4cbc067690c32fc62f61ca318589ec3b534d19f4eb7fab6f907c90a` (43,090) | CC BY 4.0 (license link on the abstract page) | `https://web.archive.org/web/20261210162356id_/https://arxiv.org/pdf/2612.13694v1`, **byte-identical** to the live PDF |
| S147 | Naman Kumar, *Limits on the Efficiency of Hash-Based Signatures*, IACR ePrint `2026/3224`, **landing page only** | Received 2026-12-05, approved 2026-12-09; "Preprint"; no later revision listed. PDF not retrieved (`U33-1`), **proofs not read or verified** | Landing page (HTML may vary through injected Cloudflare links, as for `S202`): `e027c39a7547a23d2f0a72298e803e0cdde84a7c4c7fbe44d566dfa8708e199e` (14,175) | CC BY 4.0 (landing page) | None found in the Wayback index |
| S148 | Delving Bitcoin topic #3288, 2 pages. Updates `S120`–`S121` without modifying them | **23 posts** (was 21). New: post 22 (`2026-12-10T18:09:07Z`) and post 23 (`2026-12-11T13:10:23Z`). Page 1 differs from `S120` only in one avatar URL | See per-page table | **Not verified.** Submitted content belongs to the poster; no open license found for this topic (`UW-2`). | `U33-2` for page 2; page 1 is `S120` |
| S149 | `leaf-version-0xc2.mediawiki` in `pqc-workgroup/CHECKSIGMUX` (*CHECKSIG Multiplexer*), at the commit cited by `S143`. Resolves the unpinned reference noted in the #24 report | Commit `81bcdb2182341e15ad38089888eac635d4da228413d8a03e904558b90e5d54b6` (2026-12-09T19:57:16Z; SHA-256 object format); header `Status: Draft`, `Version: 0.0.1`. The repository has advanced since | `3ab5581ccdfc7f2d5470401fcf2707061180ab667a3afbfaab804dc45884c610` (31,977) | BSD-3-Clause (header `License:` field). GitHub detects no repository license | https://github.com/pqc-workgroup/CHECKSIGMUX/blob/81bcdb2182341e15ad38089888eac635d4da228413d8a03e904558b90e5d54b6/leaf-version-0xc2.mediawiki |

### Per-page hashes of the Markdown exports (2026-12-21)

| ID | Page | SHA-256 | Bytes | Live URL |
|---|---:|---|---:|---|
| S140 | 1 | `dad6ae627799e1ef429f20bef7345296a092ae1878e8de0d0c54b6def4deefdd` | 33,875 | [`/3338.md`](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338.md) |
| S140 | 2 | `08f76873fe10a52cc46cc74df1666168b4488b2f6b3d92e663cd60ff14863333` | 26,279 | [`/3338.md?page=2`](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338.md?page=2) |
| S140 | 3 | `4ec3414c2d283d93eef15c548f7ea78aee93a63b4ddcf5f1fcbeb37ba978906f` | 46,511 | [`/3338.md?page=3`](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338.md?page=3) |
| S140 | 4 | `d25b980e5e0b58240ecb809d1ed22981434def542889b1c040fe0143557dcccd` | 31,809 | [`/3338.md?page=4`](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338.md?page=4) |
| S140 | 5 | `a9281d7f4a1ba0fb1ab47426c165f6aee01f07feb391200807f52a5d61a0eae5` | 32,911 | [`/3338.md?page=5`](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338.md?page=5) |
| S140 | 6 | `ab38578fa0ce2d376a423959eabcee00a37e81cb7fc5d7e0aa0f674c3fdcd9c0` | 30,832 | [`/3338.md?page=6`](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338.md?page=6) |
| S140 | 7 | `2fd5f9d88b4b289e67eb056f07445ca64e7bf6dbb7a16411db357d2d50ec4818` | 30,659 | [`/3338.md?page=7`](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338.md?page=7) |
| S140 | 8 | `d82170d3ea733039a2f47e9cfae4ba83caa5b7e93e2d9fee15a11dbbab7c8f42` | 34,362 | [`/3338.md?page=8`](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338.md?page=8) |
| S140 | 9 | `6a680186964feb470e6e892fb2c7e8a4a0407ba231157ca897cd2a6ce2e2addf` | 36,718 | [`/3338.md?page=9`](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338.md?page=9) |
| S140 | 10 | `001e5502987f857bb5431f38549173aa7a59edfbca33bf500df38f4c2d872a46` | 40,310 | [`/3338.md?page=10`](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338.md?page=10) |
| S140 | 11 | `e8a435836b704b4b4488bb526e069addd612985c76d7c4af2411658f343b40ef` | 31,507 | [`/3338.md?page=11`](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338.md?page=11) |
| S140 | 12 | `1feed1b0ee028b56dca14eb68f1a977ea427265f983444acc37a7411f4766445` | 25,835 | [`/3338.md?page=12`](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338.md?page=12) |
| S141 | 1 | `a8c815eb20373ec08ea10bd4c5dba51073afa8408957a8811adf82dc6e4111c3` | 33,433 | [`/3485.md`](https://delvingbitcoin.org/t/the-need-for-an-expectation-of-ecc-disabling-in-new-output-types/3485.md) |
| S141 | 2 | `25b9f4413c8be5d84a2bee7e11d315d5cc7677a4402c775353f517dbbbdb30f5` | 15,772 | [`/3485.md?page=2`](https://delvingbitcoin.org/t/the-need-for-an-expectation-of-ecc-disabling-in-new-output-types/3485.md?page=2) |
| S141 | 3 | `817fce576186c94ae4dc9fea6bbb2ed77029f334cc47cb92cc3b4a618670e72d` | 24,987 | [`/3485.md?page=3`](https://delvingbitcoin.org/t/the-need-for-an-expectation-of-ecc-disabling-in-new-output-types/3485.md?page=3) |
| S141 | 4 | `2d3090ed65b468b37e0923593b16edf959eb86fb176adff1190a5e3682a7bb69` | 38,937 | [`/3485.md?page=4`](https://delvingbitcoin.org/t/the-need-for-an-expectation-of-ecc-disabling-in-new-output-types/3485.md?page=4) |
| S141 | 5 | `d2ed91da2d795882105dbc594675d62d85bc4a1f2b0ac38264dc37f3d39628de` | 46,086 | [`/3485.md?page=5`](https://delvingbitcoin.org/t/the-need-for-an-expectation-of-ecc-disabling-in-new-output-types/3485.md?page=5) |
| S141 | 6 | `84e8cd73e7bb1a73a7968ff8e148d4d6fa9b5167aef4cbbb1e4f363442507aba` | 12,224 | [`/3485.md?page=6`](https://delvingbitcoin.org/t/the-need-for-an-expectation-of-ecc-disabling-in-new-output-types/3485.md?page=6) |
| S142 | 1 | `5315c1488e4e4f1c18e6ab58dfd906acac1c3ff07b6f69db5cde650577b5be46` | 9,692 | [`/3459.md`](https://delvingbitcoin.org/t/simply-modernized-bitcoin-cryptography/3459.md) |
| S143 | 1 | `ebad3ff1d87f1a8fc92ef333f75d2aa7c01ac261877cdcfdc9e15d315adf0057` | 28,745 | [`/3789.md`](https://delvingbitcoin.org/t/waystone-bitcoin-cryptography-upgrade-proposal/3789.md) |
| S143 | 2 | `86507e5d2ea390c5cc2a5dce4be2934bc7409591e70bcd324712d62d5f83cde9` | 22,490 | [`/3789.md?page=2`](https://delvingbitcoin.org/t/waystone-bitcoin-cryptography-upgrade-proposal/3789.md?page=2) |
| S143 | 3 | `bf9f335b58524b84838991e8d41540fa872ec1bad6df0ae232c518ccc821ffff` | 27,509 | [`/3789.md?page=3`](https://delvingbitcoin.org/t/waystone-bitcoin-cryptography-upgrade-proposal/3789.md?page=3) |
| S143 | 4 | `3941074438eddf1d4f628db8392029719cda17e902a9c0fc13ee66f39a91220e` | 43,550 | [`/3789.md?page=4`](https://delvingbitcoin.org/t/waystone-bitcoin-cryptography-upgrade-proposal/3789.md?page=4) |
| S143 | 5 | `ffc7ee55c18015c9289aabb43bdbd412defe13c781abad55e024a7f9ea7ecd09` | 23,065 | [`/3789.md?page=5`](https://delvingbitcoin.org/t/waystone-bitcoin-cryptography-upgrade-proposal/3789.md?page=5) |
| S143 | 6 | `9952e5a8da986350ff0cac84500a9b4e1b7247003fc17777be70e99aff7429ef` | 28,135 | [`/3789.md?page=6`](https://delvingbitcoin.org/t/waystone-bitcoin-cryptography-upgrade-proposal/3789.md?page=6) |
| S143 | 7 | `66e81b100c7630a04be591ec4b48f6537c107632c44f4d1af4549d31c5552721` | 8,477 | [`/3789.md?page=7`](https://delvingbitcoin.org/t/waystone-bitcoin-cryptography-upgrade-proposal/3789.md?page=7) |
| S144 | 1 | `01ccefc3c5f881ddd1ebe8635c15f63b3a9ca518e0afd9616763683e69a4ad38` | 39,778 | [`/3454.md`](https://delvingbitcoin.org/t/reducing-the-stateless-shrincs-signature-size-constructions-trade-offs-and-open-research/3454.md) |
| S145 | 1 | `ada1e3a962ea2b27554bf31b0672e2afebc7fcf0aa1c799d8eaf69b3ea2fec5b` | 45,268 | [`/3446.md`](https://delvingbitcoin.org/t/empirical-block-space-latency-benchmarks-for-post-quantum-signatures-under-bip-360-depth-1-p2mr-reproducible-offline-rust-cli/3446.md) |
| S145 | 2 | `3ce4c5786a384a753a23c3dbfa56755080978a0ccd44411069a6c10872a1b588` | 12,174 | [`/3446.md?page=2`](https://delvingbitcoin.org/t/empirical-block-space-latency-benchmarks-for-post-quantum-signatures-under-bip-360-depth-1-p2mr-reproducible-offline-rust-cli/3446.md?page=2) |
| S148 | 1 | `423d8754698548568fa2575759d2d8796eb3f9d0a4e4c6487ed2614c129e476f` | 49,062 | [`/3288.md`](https://delvingbitcoin.org/t/separate-leaf-types-for-ecc-and-pqc-scripts/3288.md) |
| S148 | 2 | `5286632ae2cfb4788e4a8f09833f9c8783b9eb41a99f3d06e7839cdc42b0d52c` | 10,844 | [`/3288.md?page=2`](https://delvingbitcoin.org/t/separate-leaf-types-for-ecc-and-pqc-scripts/3288.md?page=2) |

### Integrity cross-checks

- Every Markdown page was downloaded twice; the two copies are byte-identical. The live pages are not immutable: an edit, a new post or a changed avatar URL changes the hash.
- The arXiv PDF is identical from `/pdf/2612.13694`, `/pdf/2612.13694v1` and the Wayback capture.
- `bip-0360.mediawiki` at commit `01b72c1d9261c9c8fef2708387824180c217ee4f`, the revision cited by `S143`: git blob `87fb4bda9e30b1326f18fd87405786f936a26161`, SHA-256 `2b49e40413000f2a578c1f46e97c48dd1aa0e69790187b3f8c95372937166b1c` (36,033). It differs from `S65` in one paragraph on witness size (PR #2406, 2026-12-15).
- The opening post of `S140` was compared with its 2026-12-08 capture. The differences are the secp256k1 hybrids, the figure, the link to `S143` and the edit log.
- Some topic post numbers are missing from the public exports. Their content is unknown.

```sh
curl -sSL -o 3338-p1.md "https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338.md"
curl -sSL -o 3338-p2.md "https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338.md?page=2"
curl -sSL -o 3338.json "https://delvingbitcoin.org/t/3338.json"
curl -sSL -o 2612.13694v1.pdf "https://arxiv.org/pdf/2612.13694v1"
curl -sSL -o 3224.html "https://eprint.iacr.org/2026/3224"
curl -sSL -o leaf-version-0xc2.mediawiki "https://raw.githubusercontent.com/pqc-workgroup/CHECKSIGMUX/81bcdb2182341e15ad38089888eac635d4da228413d8a03e904558b90e5d54b6/leaf-version-0xc2.mediawiki"
sha256sum *
```

### Inaccessible or unresolved sources (#33)

| # | Source | Status | What is missing / next step |
|---|---|---|---|
| U33-1 | `S147` origin PDF `https://eprint.iacr.org/2026/3224.pdf` | **Inaccessible to automated retrieval**: HTTP 403 (Cloudflare challenge, same class as `U1`/`UW-1`/`U47-1`). The Wayback index holds only an HTTP 403 capture. | A human downloads the PDF in a browser and records its SHA-256. The proofs need independent review. |
| U33-2 | Immutable copies of the pages of `S140`–`S145` and `S148` as read on 2026-12-21 | Only page 1 of `S143` has a byte-identical capture; page 1 of `S141` matches except for one avatar URL. Earlier HTML captures exist for some other pages but show earlier states. No new capture was requested in this task. | Request Wayback captures of the `.md` pages and compare them with the per-page hashes. Later edits may prevent a match. |
| U33-3 | Linked proposals and posts: Tripwire mailing-list messages (`bitcoindev`), Delving #3559 (Hashcover), #3578, #3835 (Hashstone), #3838 (Stonehedge) | Not read or pinned. The report uses only what the pinned topics say about the Tripwire. | Pin them if step (d) relies on the exact trigger rule or on an opt-in variant. |
| U33-4 | Newer drafts: BIP 360 at `1520e170e6a3754924acaf6402bfb400a0f51c7b` (PR #2413, 2026-12-18) and `bitcoin/bips#2407` (BIP 363) at head `19e39029f73ff8a1b096ec67798d8d9675955406` (open, seen 2026-12-21) | Observed only; neither diff was read. `S65` and `S203` stay the pinned revisions. | Compare with `S65` and `S203` in a separate watch task. |
| U33-5 | P-521 seed reconstruction cited by `S140` and `S143` (`https://www.anthropic.com/research/ecdsa-curve-origins`), and the checks posted in `S140` post 154 | Not read, pinned or reproduced. | Reproduce the seed derivation and candidate search independently before using it in any P-521 assessment. |
| U33-6 | Code and data behind `S144` and `S145` | Not downloaded, built or run. | Pin commits and reproduce before using any figure. |

## Non-confiscation migration (#39)

Recorded 2026-12-21 UTC by an AI research agent (`claude-opus-5-5`) for [issue #39](https://github.com/Jayvy2002/bitcoin-quantum-resilience/issues/39) ([R39-non-confiscation-migration.md](R39-non-confiscation-migration.md)). No new source is pinned; `S220`–`S239` stay unused. Existing pins are reused without change. The files used for `S02`, `S07`, `S41`, `S66`, `S140` (12 pages), `S141` (6 pages), `S142`, `S143` (7 pages) and `S148` (2 pages) were downloaded again on 2026-12-21, and all 32 matched the SHA-256 values recorded above. `S40` was read at its pinned commit for the policy constants. `U33-3` stays open: the report describes the Tripwire only as the pinned topics do, and does not rely on its exact trigger rule. The original posts summarized by `S07` and `S41` were not read or pinned. Posts #1–#21 of topic #3288, pinned as `S120` and `S121`, were read in the newer `S148` pages.
