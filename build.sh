#!/usr/bin/env bash
# build.sh — Build the Levion 6.12 kernel for the OnePlus 9 / 9 Pro (SM8350)
#
# Usage:
#   ./build.sh                 # full build: Image + dtb.img + dtbo.img + signed zip
#   ./build.sh -d | --dirty    # skip the clean step, rebuild only what changed (any mode)
#   ./build.sh -b | --reuse-btf  # dirty build that keeps the type info (BTF) of the last
#                              # normal build: saves ~18 GB RAM, for local tests only
#   ./build.sh --image         # only build Image, dtb.img and dtbo.img (no zip)
#   ./build.sh --dtbo          # only rebuild dtb.img and dtbo.img
#   ./build.sh --obj mm/memory.o   # compile one object or folder and stop
#   ./build.sh --zip           # only pack the zip from an existing build
#
# Environment:
#   LEVION_OUT=<dir>       build folder (default: <parent>/levion-6.12-out)
#   LEVION_JOBS=<n>        make jobs (default: all cores)
#   LEVION_KEY_DIR=<dir>   signing keys (default: <parent>/vendor_aox-priv_keys-template)
#
# All drivers are built in, so there are no modules and no vendor_dlkm.img.
# The zip replaces boot, dtbo and the DTB inside vendor_boot. A 5.4 zip does
# not put the 5.4 DTB back: restore the boot, vendor_boot and dtbo images to
# go back to 5.4.

set -euo pipefail

KDIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PARENT="$(dirname "${KDIR}")"
OUT="${LEVION_OUT:-${PARENT}/levion-6.12-out}"
JOBS="${LEVION_JOBS:-$(nproc)}"
KEY_DIR="${LEVION_KEY_DIR:-${PARENT}/vendor_aox-priv_keys-template}"
AK3_DIR="${PARENT}/AnyKernel3"
AK3_REPO="https://github.com/varakumar02/AnyKernel3.git"
AK3_BRANCH="op9"
ZIP_DIR="${PARENT}/levion-6.12-zips"
DEFCONFIG="levion_defconfig"
BOOT="${OUT}/arch/arm64/boot"

# Pinned: the 5.4 script tracks the latest release in toolchains/neutron-clang
NEUTRON_REPO="Neutron-Toolchains/clang-build-catalogue"
NEUTRON_TAG="06092026"
NEUTRON_SHA256="531083928c8e37f6b31e324dbfd0b5a8323f989b1c57ff2c1368b889b5b1bd30"
NEUTRON_DIR="${PARENT}/toolchains/neutron-clang-${NEUTRON_TAG}"

green()  { echo -e "\e[1;32m$*\e[0m"; }
yellow() { echo -e "\e[1;93m$*\e[0m"; }
die()    { echo -e "\e[1;31m[✗] $*\e[0m"; exit 1; }

MODE="all"; DIRTY=0; REUSE_BTF=0; OBJ_TARGET=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --image) MODE="image"; shift ;;
        --dtbo)  MODE="dtbo";  shift ;;
        --zip)   MODE="zip";   shift ;;
        --obj)
            MODE="obj"; OBJ_TARGET="${2:-}"
            [ -n "${OBJ_TARGET}" ] || die "--obj needs a path, e.g. --obj mm/memory.o"
            shift 2 ;;
        -d|--dirty) DIRTY=1; shift ;;
        -b|--reuse-btf) DIRTY=1; REUSE_BTF=1; shift ;;
        -h|--help)  sed -n '2,22p' "$0"; exit 0 ;;
        *) die "Unknown arg: $1" ;;
    esac
done

# Everything printed also goes to <parent>/levion-6.12-build.log
LOG="${PARENT}/levion-6.12-build.log"
exec > >(tee "${LOG}") 2>&1
SECONDS=0
TMP="$(mktemp -d)"; chmod 700 "${TMP}"
on_exit() {
    local rc=$?
    rm -rf "${TMP}"
    [ "${rc}" -eq 0 ] || echo -e "\e[1;31m[✗] Failed after $((SECONDS / 60))m $((SECONDS % 60))s, log: ${LOG}\e[0m"
}
trap on_exit EXIT

setup_clang() {
    if [ "$(cat "${NEUTRON_DIR}/.release" 2>/dev/null)" != "${NEUTRON_TAG}" ]; then
        yellow "[*] Importing Neutron Clang ${NEUTRON_TAG}..."
        local tar="${TMP}/clang.tar.zst" stage
        curl -fL --retry 3 -o "${tar}" \
            "https://github.com/${NEUTRON_REPO}/releases/download/${NEUTRON_TAG}/neutron-clang-${NEUTRON_TAG}.tar.zst"
        echo "${NEUTRON_SHA256}  ${tar}" | sha256sum --check --status || die "Neutron Clang checksum mismatch"
        mkdir -p "$(dirname "${NEUTRON_DIR}")"
        stage="$(mktemp -d "$(dirname "${NEUTRON_DIR}")/.clang.XXXXXX")"
        tar --zstd -xf "${tar}" -C "${stage}" --strip-components=1
        "${stage}/bin/clang" --version >/dev/null || die "Neutron Clang does not run"
        echo "${NEUTRON_TAG}" > "${stage}/.release"
        rm -rf "${NEUTRON_DIR}" "${tar}"; mv "${stage}" "${NEUTRON_DIR}"
    fi
    export PATH="${NEUTRON_DIR}/bin:${PATH}"
    green "[✓] $(clang --version | head -1)"
}

# Shown in uname -v and /proc/version; can be set for one build from the environment
export KBUILD_BUILD_USER="${KBUILD_BUILD_USER:-varakumar02}"
export KBUILD_BUILD_HOST="${KBUILD_BUILD_HOST:-levion}"

kmake() { make -C "${KDIR}" O="${OUT}" ARCH=arm64 LLVM=1 LLVM_IAS=1 CROSS_COMPILE=aarch64-linux-gnu- CLANG_AUTOFDO_PROFILE="${KDIR}/gki/aarch64/afdo/kernel.afdo" -j"${JOBS}" "$@"; }

configure() {
    # Reload the defconfig only when it changed, so dirty builds stay dirty
    if ! cmp -s "${KDIR}/arch/arm64/configs/${DEFCONFIG}" "${OUT}/.levion_defconfig" || [ ! -f "${OUT}/.config" ]; then
        kmake "${DEFCONFIG}"
        cp "${KDIR}/arch/arm64/configs/${DEFCONFIG}" "${OUT}/.levion_defconfig"
    else
        kmake olddefconfig
    fi
    ! grep -E '^CONFIG_[A-Za-z0-9_]+=m$' "${OUT}/.config" || die "All drivers must be built in (=y), see the =m options above"
}

# The tree and config the saved type info belongs to
source_state() { local s; s="$(git -C "${KDIR}" stash create)"; echo "${s:-$(git -C "${KDIR}" rev-parse HEAD)}"; }

save_btf() {
    [ -s "${OUT}/.tmp_vmlinux1.btf.o" ] || return 0
    cp "${OUT}/.tmp_vmlinux1.btf.o" "${OUT}/.levion_btf.o"
    cp "${OUT}/.config" "${OUT}/.levion_btf.config"
    echo "${BUILT_FROM}" > "${OUT}/.levion_btf.commit"
}

# Puts a stand-in for pahole in front that hands out the saved type info. Types that
# changed inside a .c file can't be noticed here, so those files are listed.
reuse_btf() {
    local from changed real
    [ -s "${OUT}/.levion_btf.o" ] || die "No saved type info, run a normal build (-d) first"
    cmp -s "${OUT}/.config" "${OUT}/.levion_btf.config" || die "The config changed since the last normal build, use -d"
    from="$(cat "${OUT}/.levion_btf.commit")"
    changed="$(git -C "${KDIR}" diff --name-only "${from}" -- '*.c' '*.h' '*.S')" || die "The last normal build's source is gone, use -d"
    ! grep '\.h$' <<< "${changed}" || die "These headers changed since the last normal build, use -d"
    yellow "[*] Reusing type info. Only right if no struct, enum or function signature changed in:"
    echo "${changed:-(no source changes)}"
    real="$(command -v pahole)"; mkdir "${TMP}/bin"
    cat > "${TMP}/bin/pahole" <<EOF
#!/usr/bin/env bash
for a in "\$@"; do
    case "\$a" in --btf_encode_detached=*) exec llvm-objcopy --dump-section .BTF="\${a#*=}" "${OUT}/.levion_btf.o" /dev/null ;; esac
done
exec "${real}" "\$@"
EOF
    chmod +x "${TMP}/bin/pahole"; export PATH="${TMP}/bin:${PATH}"
}

build_image() {
    if [ "${REUSE_BTF}" -eq 1 ]; then reuse_btf; else BUILT_FROM="$(source_state)"; fi
    kmake Image dtb.img dtbo.img
    [ "${REUSE_BTF}" -eq 1 ] || save_btf
}

sign_zip() {
    local zip="$1"
    openssl pkcs8 -inform DER -nocrypt -in "${KEY_DIR}/releasekey.pk8" -out "${TMP}/key.pem"
    openssl pkcs12 -export -in "${KEY_DIR}/releasekey.x509.pem" -inkey "${TMP}/key.pem" \
        -name releasekey -passout pass:levion -out "${TMP}/key.p12"
    jarsigner -keystore "${TMP}/key.p12" -storetype PKCS12 -storepass levion \
        -sigalg SHA256withRSA -digestalg SHA-256 "${zip}" releasekey >/dev/null
    jarsigner -verify "${zip}" | grep -q "jar verified" || die "Zip signature check failed"
}

pack_zip() {
    local stage="${TMP}/ak3" f zip avb=()
    for f in Image dtb.img dtbo.img; do [ -s "${BOOT}/$f" ] || die "Missing ${BOOT}/$f"; done
    [ -d "${AK3_DIR}" ] || git clone --depth 1 -b "${AK3_BRANCH}" "${AK3_REPO}" "${AK3_DIR}"

    # Clean copy of the committed template, so nothing leaks to or from 5.4 zips
    mkdir -p "${stage}" "${ZIP_DIR}"
    git -C "${AK3_DIR}" archive "${AK3_BRANCH}" META-INF LICENSE anykernel.sh banner tools | tar -xf - -C "${stage}"
    sed -i 's/^kernel\.string=.*/kernel.string=### Levion 6.12 Kernel for OnePlus 9\/Pro ###/; s/^supported\.versions=.*/supported.versions=16-17/' "${stage}/anykernel.sh"
    cp "${BOOT}/Image" "${BOOT}/dtbo.img" "${stage}/"
    cp "${BOOT}/dtb.img" "${stage}/dtb"

    if [ -f "${KEY_DIR}/avb.pk8" ]; then
        openssl pkcs8 -inform DER -nocrypt -in "${KEY_DIR}/avb.pk8" -out "${TMP}/avb.pem"
        avb=(--key "${TMP}/avb.pem" --algorithm SHA256_RSA4096)
    fi
    python3 "${KDIR}/scripts/avbtool.py" add_hash_footer --image "${stage}/dtbo.img" \
        --partition_name dtbo --partition_size 25165824 "${avb[@]}"

    zip="${ZIP_DIR}/Levion-6.12-$(date +%Y%m%d-%H%M)"
    [ "${REUSE_BTF}" -eq 0 ] || zip+="-localtest"
    (cd "${stage}" && zip -qr9 "${zip}.zip" .)
    if [ -f "${KEY_DIR}/releasekey.pk8" ] && [ -f "${KEY_DIR}/releasekey.x509.pem" ]; then
        sign_zip "${zip}.zip"; mv "${zip}.zip" "${zip}-signed.zip"; zip="${zip}-signed.zip"
    else
        mv "${zip}.zip" "${zip}-unsigned.zip"; zip="${zip}-unsigned.zip"
    fi
    # Crash dumps can only be read with the matching vmlinux
    cp "${OUT}/System.map" "${zip%.zip}.System.map"
    green "[✓] ${zip} ($(du -h "${zip}" | cut -f1))"
}

mkdir -p "${OUT}"
if [ "${MODE}" != "zip" ]; then
    setup_clang
    if [ "${DIRTY}" -eq 0 ] && [[ "${MODE}" == "all" || "${MODE}" == "image" ]]; then
        yellow "[*] Cleaning ${OUT}..."; kmake mrproper; rm -f "${OUT}/.levion_defconfig"
    fi
    configure
fi

case "${MODE}" in
    obj)   kmake "${OBJ_TARGET}" ;;
    dtbo)  kmake dtb.img dtbo.img ;;
    zip)   pack_zip ;;
    image) build_image ;;
    all)   build_image; pack_zip ;;
esac
green "[✓] Done in $((SECONDS / 60))m $((SECONDS % 60))s, log: ${LOG}"
