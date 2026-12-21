# Test vectors from RFC 9964

These files are the three JOSE examples in **RFC 9964, "ML-DSA for JSON Object Signing and Encryption (JOSE) and CBOR Object Signing and Encryption (COSE)", Appendix A.1** (M. Prorock, O. Steele; May 2026), https://www.rfc-editor.org/rfc/rfc9964.html.

| File | Parameter set | Where in rfc9964.txt | Key id in the example |
|---|---|---|---|
| `ml-dsa-44.json` | ML-DSA-44 | lines 628 to 821 | `T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o` |
| `ml-dsa-65.json` | ML-DSA-65 | lines 825 to 1089 | `Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM` |
| `ml-dsa-87.json` | ML-DSA-87 | lines 1093 to 1448 | `tRn1JNIkgMsABVQBlXeDHxAIcclh-2IX0UdDEzPt5XU` |

They were extracted from the RFC's text version (SHA-256 `8c42035b948301b197d431de8b3f40019bdaa3bb40150dc523306923948f34cf`, fetched from rfc-editor.org on 21 December 2026). The only change is layout: the RFC wraps long strings across lines, and here each value is on one line. No value was altered; the tests check that each example is consistent with itself.

**The `priv` values are the RFC's published all-zero test seed.** They are public test data, not a secret, and they protect nothing. They are the one exception to this repository's rule against committing seeds (decisions D33). Do not add any other key material here.

## Licence

Copyright (c) 2026 IETF Trust and the persons identified as authors of the code. All rights reserved.

Redistribution and use in source and binary forms, with or without modification, is permitted pursuant to, and subject to the license terms contained in, the Revised BSD License set forth in Section 4.c of the IETF Trust's Legal Provisions Relating to IETF Documents (https://trustee.ietf.org/license-info).
