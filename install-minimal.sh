#!/bin/sh
set -eu

fail() {
    echo "[-] $*" >&2
    exit 1
}

echo "[+] Initialize"
GDBINIT_PATH="${GEF_GDBINIT_PATH:-/root/.gdbinit}"
GEF_DIR="${GEF_INSTALL_DIR:-/root/.gef}"
GEF_PKGDIR="${GEF_DIR}/gef"
GEF_REPO="MarcoApollonio02/gef"
GEF_REF="dev"
GEF_ARCHIVE_URL="https://github.com/${GEF_REPO}/archive/refs/heads/${GEF_REF}.tar.gz"

case "${GEF_DIR}" in /*) ;; *) fail "GEF_INSTALL_DIR must be an absolute path: ${GEF_DIR}" ;; esac
case "${GDBINIT_PATH}" in /*) ;; *) fail "GEF_GDBINIT_PATH must be an absolute path: ${GDBINIT_PATH}" ;; esac

echo "[+] Check if another gef is installed"
if [ -e "${GEF_PKGDIR}" ]; then
    echo "[-] ${GEF_PKGDIR} already exists. Please delete or rename."
    echo "[-] INSTALLATION FAILED"
    exit 1
fi

echo "[+] Create .gef directory"
if [ ! -e "${GEF_DIR}" ]; then
    mkdir -p "${GEF_DIR}"
fi

echo "[+] Download gef"
TMPDIR_GEF="$(mktemp -d)"
GEF_STAGE_DIR="$(mktemp -d "${GEF_DIR}/.gef-install.XXXXXX")"
PROMOTION_STARTED=0
INSTALL_COMMITTED=0
cleanup() {
    rm -rf "${TMPDIR_GEF}" "${GEF_STAGE_DIR}"
    if [ "${PROMOTION_STARTED}" = "1" ] && [ "${INSTALL_COMMITTED}" != "1" ]; then
        rm -rf "${GEF_PKGDIR}" "${GEF_DIR}/gef-bootstrap.py" "${GEF_DIR}/.gef-archive.sha512"
        [ ! -e "${GEF_STAGE_DIR}.bootstrap-backup" ] || mv "${GEF_STAGE_DIR}.bootstrap-backup" "${GEF_DIR}/gef-bootstrap.py"
        [ ! -e "${GEF_STAGE_DIR}.checksum-backup" ] || mv "${GEF_STAGE_DIR}.checksum-backup" "${GEF_DIR}/.gef-archive.sha512"
    fi
}
trap cleanup 0 HUP INT TERM
wget -q "${GEF_ARCHIVE_URL}" -O "${TMPDIR_GEF}/gef.tar.gz"
if [ ! -s "${TMPDIR_GEF}/gef.tar.gz" ]; then
    fail "Downloading ${GEF_ARCHIVE_URL} failed."
fi
tar -xzf "${TMPDIR_GEF}/gef.tar.gz" -C "${TMPDIR_GEF}"
GEF_SRC="$(find "${TMPDIR_GEF}" -maxdepth 1 -mindepth 1 -type d | head -n 1)"
[ -d "${GEF_SRC}/gef" ] || fail "Archive does not contain the gef package."
[ -f "${GEF_SRC}/gef-bootstrap.py" ] || fail "Archive does not contain gef-bootstrap.py."
cp -r "${GEF_SRC}/gef" "${GEF_STAGE_DIR}/gef"
cp "${GEF_SRC}/gef-bootstrap.py" "${GEF_STAGE_DIR}/gef-bootstrap.py"
sha512sum "${TMPDIR_GEF}/gef.tar.gz" | awk '{print $1}' > "${GEF_STAGE_DIR}/.gef-archive.sha512"
[ ! -e "${GEF_DIR}/gef-bootstrap.py" ] || cp "${GEF_DIR}/gef-bootstrap.py" "${GEF_STAGE_DIR}.bootstrap-backup"
[ ! -e "${GEF_DIR}/.gef-archive.sha512" ] || cp "${GEF_DIR}/.gef-archive.sha512" "${GEF_STAGE_DIR}.checksum-backup"
PROMOTION_STARTED=1
mv "${GEF_STAGE_DIR}/gef" "${GEF_PKGDIR}"
mv "${GEF_STAGE_DIR}/gef-bootstrap.py" "${GEF_DIR}/gef-bootstrap.py"
mv "${GEF_STAGE_DIR}/.gef-archive.sha512" "${GEF_DIR}/.gef-archive.sha512"
rm -f "${GEF_DIR}/gef.py"
INSTALL_COMMITTED=1
rm -f "${GEF_STAGE_DIR}.bootstrap-backup" "${GEF_STAGE_DIR}.checksum-backup"

echo "[+] Setup gef"
STARTUP_COMMAND="python sys.path.insert(0, \"${GEF_DIR}\"); from gef import *; Gef.main()"
if ! grep -Fqx "${STARTUP_COMMAND}" "${GDBINIT_PATH}" 2>/dev/null; then
    printf '%s\n' "${STARTUP_COMMAND}" >> "${GDBINIT_PATH}"
fi

echo "[+] INSTALLATION SUCCESSFUL"
exit 0
