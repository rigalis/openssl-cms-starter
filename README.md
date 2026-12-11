# openssl cms starter

Small starter for the OpenSSL side of my OSS-CRS proposal work. It is a
harness skeleton plus a coverage check for one claim: the stock OpenSSL
fuzzers do not reach the CMS decrypt path that was fixed for
CVE-2025-15467.

## run it

Needs OpenSSL headers and libcrypto. The test cert and key in this
directory are OpenSSL's own test pair (`servercert.pem`,
`serverkey.pem`), copied from their test suite. The input file is
theirs too.

```
make run
```

That builds `cms_harness` with address sanitizer and runs
`encDataWithTooLongIV.pem` through `CMS_decrypt`. On a patched OpenSSL
(I ran this against 4.1.1) it prints:

```
decrypt failed: error:0300007A:digital envelope routines::cipher parameter error
```

It still exits 0. Empty or junk input reports a parse failure and
exits 1.

## coverage check

```
./coverage.sh
```

This builds OpenSSL at the pre-fix commit `192fd36c` (parent of the
master fix `0ddd6b6b`) in `../build-openssl`, with coverage and
address sanitizer. It runs the regression input through a driver
built from the stock `fuzz/cms.c`, prints coverage for
`evp_cipher_get_asn1_aead_params`, then runs this harness on the
same input.

What I saw when I ran it on 11 Dec 2026:

- Stock driver: exited 0. In the gcov output every line of the
  function was never executed, including lines 217 and 220 in
  `crypto/evp/evp_lib.c`, which are the lines the fix changed.
- This harness, pre-fix build: AddressSanitizer stopped it with a
  stack-buffer-overflow, a 17 byte write into the 16 byte `iv`
  buffer. The top frames were `evp_lib.c:220` and `CMS_decrypt` in
  `cms_smime.c:892`.

```
ERROR: AddressSanitizer: stack-buffer-overflow
WRITE of size 17
    #1 asn1_type_get_int_oct crypto/asn1/evp_asn1.c:77
    #3 evp_cipher_get_asn1_aead_params crypto/evp/evp_lib.c:220
    #8 CMS_decrypt crypto/cms/cms_smime.c:892
    #9 do_cms harness.c:97
```

## what this does not show

- No fuzzing. One input, one run, in each direction.
- The harness loads the recipient key and cert from files in the
  current directory. A real fuzz target would load them once at
  startup.
- Coverage comes from this one input only. It shows the stock target
  did not take the decrypt path here. It does not show what a corpus
  run would reach.
- The pre-fix build is a local build at that commit. I did not diff
  it against the OSS-Fuzz build.

The harness has a `FuzzerTestOneInput` entry point if someone wants
to point libFuzzer at it later.
