#!/bin/sh
# build openssl at the pre-fix commit with coverage and asan,
# then check two things on the regression input:
#   1. the stock fuzz/cms.c driver never reaches the patched lines
#   2. this harness does reach them (it may crash under asan)
# patched lines are in evp_cipher_get_asn1_aead_params,
# crypto/evp/evp_lib.c lines 217-220 at the commit below.
set -eu

PREFIX_COMMIT=192fd36cfaed822d73288bd1437e821f75071f18
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
WORK=${WORK:-$ROOT/../build-openssl}
SRC=$WORK/openssl

mkdir -p "$WORK"
if [ ! -d "$SRC/.git" ]; then
    git clone --filter=blob:none --no-checkout \
        https://github.com/openssl/openssl.git "$SRC"
fi
git -C "$SRC" fetch --depth 1 origin "$PREFIX_COMMIT"
git -C "$SRC" checkout FETCH_HEAD

cd "$SRC"
if [ ! -f Makefile ]; then
    ./Configure no-shared -O1 -g --coverage \
        -fsanitize=address -fno-omit-frame-pointer
fi
make -j"$(nproc)" build_sw

# tiny main so the stock fuzz target can run one file
cat > "$WORK/stock_main.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
int FuzzerInitialize(int *argc, char ***argv);
int FuzzerTestOneInput(const unsigned char *data, size_t size);
void FuzzerCleanup(void);
int main(int argc, char **argv)
{
    FILE *f;
    unsigned char *buf;
    long n;
    int r;
    if (argc < 2)
        return 2;
    if (!FuzzerInitialize(&argc, &argv))
        return 2;
    f = fopen(argv[1], "rb");
    if (f == NULL)
        return 2;
    if (fseek(f, 0, SEEK_END) != 0 || (n = ftell(f)) < 0 ||
        fseek(f, 0, SEEK_SET) != 0)
        return 2;
    buf = malloc(n > 0 ? (size_t)n : 1);
    if (buf == NULL || fread(buf, 1, (size_t)n, f) != (size_t)n)
        return 2;
    fclose(f);
    r = FuzzerTestOneInput(buf, (size_t)n);
    FuzzerCleanup();
    free(buf);
    return r;
}
EOF

cc -g -O1 --coverage -fsanitize=address \
    "$SRC/fuzz/cms.c" "$WORK/stock_main.c" -o "$WORK/stock_cms" \
    -I"$SRC/include" -L"$SRC" -lcrypto -ldl -pthread

rm -f "$ROOT/cms_harness"
make -C "$ROOT" OPENSSL_DIR="$SRC" OPENSSL_LIBDIR="$SRC" \
    CFLAGS="-g -O1 --coverage -fsanitize=address -fno-omit-frame-pointer" \
    cms_harness
cp "$ROOT/cms_harness" "$WORK/cms_harness"

cd "$ROOT"
rm -f "$SRC/crypto/evp/libcrypto-lib-evp_lib.gcda"
echo "--- stock cms.c driver on the regression input ---"
"$WORK/stock_cms" encDataWithTooLongIV.pem
echo "stock driver exited 0"

cd "$SRC"
gcov crypto/evp/libcrypto-lib-evp_lib.gcno >/dev/null
cp evp_lib.c.gcov "$WORK/stock_evp_lib.gcov"
echo "--- evp_cipher_get_asn1_aead_params, stock driver ---"
sed -n '/evp_cipher_get_asn1_aead_params/,/^}/p' "$WORK/stock_evp_lib.gcov"

cd "$ROOT"
echo "--- this harness on the regression input (pre-fix) ---"
"$WORK/cms_harness" encDataWithTooLongIV.pem || \
    echo "harness exited non-zero (see report above, if any)"
