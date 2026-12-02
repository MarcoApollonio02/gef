#!/bin/sh
set -eu

fail() { echo "[-] $*" >&2; exit 1; }

echo "[+] Initialize"
GDBINIT_PATH="${GEF_GDBINIT_PATH:-/root/.gdbinit}"
GEF_DIR="${GEF_INSTALL_DIR:-/root/.gef}"
GEF_PKGDIR="${GEF_DIR}/gef"
GEF_REPO="MarcoApollonio02/gef"
GEF_REF="dev"
GEF_ARCHIVE_URL="https://github.com/${GEF_REPO}/archive/refs/heads/${GEF_REF}.tar.gz"
GEF_VENV_PATH="${GEF_DIR}/.venv-gef"
GEF_VENV_BIN_PATH="${GEF_VENV_PATH}/bin"

case "${GEF_DIR}" in /*) ;; *) fail "GEF_INSTALL_DIR must be an absolute path: ${GEF_DIR}" ;; esac
case "${GDBINIT_PATH}" in /*) ;; *) fail "GEF_GDBINIT_PATH must be an absolute path: ${GDBINIT_PATH}" ;; esac

echo "[+] User check"
if [ "$(id -u)" != "0" ]; then
    echo "[-] Detected non-root user."
    echo "[-] INSTALLATION FAILED"
    exit 1
fi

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

echo "[+] apt"
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y tzdata
apt-get install -y gdb-multiarch wget unzip
apt-get install -y binutils python3-dev gcc make ruby-dev git file colordiff imagemagick

# Since installing bpftool fails inside a container, it is excluded.
if [ ! -f /.dockerenv ]; then
    apt-get install -y bpftool
fi

# Installing binwalk requires a large number of packages and takes a significant amount of time,
# so please enable it only when necessary.
#apt-get install -y binwalk

echo "[+] Install uv"
if [ -z "$(command -v uv)" ]; then
    wget -qO- https://astral.sh/uv/install.sh | sh
    . $HOME/.local/bin/env
fi

echo "[+] Check GDB Python version"
GDB_BIN="$(command -v gdb-multiarch || command -v gdb)" || fail "gdb is not installed."
GDB_PYTHON_VERSION="$("${GDB_BIN}" -q -nx -batch -ex 'python import sys; print("%d.%d" % sys.version_info[:2])')"

echo "[+] Setup venv"
if [ ! -e "${GEF_VENV_PATH}" ]; then
    uv venv --no-project --python "cpython${GDB_PYTHON_VERSION}" "${GEF_VENV_PATH}"
fi
GEF_VENV_PYTHON_VERSION="$("${GEF_VENV_PATH}/bin/python" -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
[ "${GEF_VENV_PYTHON_VERSION}" = "${GDB_PYTHON_VERSION}" ] || fail "${GEF_VENV_PATH} uses Python ${GEF_VENV_PYTHON_VERSION}, but GDB uses Python ${GDB_PYTHON_VERSION}. Recreate the environment."

echo "[+] pip3"
uv pip install --python "${GEF_VENV_PATH}" "filebytes @ git+https://github.com/sashs/filebytes.git" # for Ubuntu 26.04
uv pip install --python "${GEF_VENV_PATH}" setuptools crccheck unicorn capstone ropper keystone-engine tqdm magika codext angr pillow pyzbar cffi gmpy2

# The GEF installer installs `seccomp-tools` if neither `ceccomp` nor `seccomp-tools` is found.
# I recomend `ceccomp`, but its build is not simple. Install it manually if needed.
echo "[+] Install seccomp-tools"
if [ -z "$(command -v seccomp-tools)" ] && [ -z "$(command -v ceccomp)" ]; then
    gem install -i "${GEF_VENV_PATH}" seccomp-tools
fi

echo "[+] Install one_gadget"
if [ -z "$(command -v one_gadget)" ]; then
    gem install -i "${GEF_VENV_PATH}" one_gadget
fi

echo "[+] Install rp++"
if [ "$(uname -m)" = "x86_64" ]; then
    if [ -z "$(command -v rp-lin)" ]; then
        wget -q https://github.com/0vercl0k/rp/releases/download/v2.1.5/rp-lin-clang.zip -P /tmp
        unzip /tmp/rp-lin-clang.zip -d "${GEF_VENV_BIN_PATH}"
        rm /tmp/rp-lin-clang.zip
    fi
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
    echo "[-] Downloading ${GEF_ARCHIVE_URL} failed."
    rm -rf "${TMPDIR_GEF}"
    echo "[-] INSTALLATION FAILED"
    exit 1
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
