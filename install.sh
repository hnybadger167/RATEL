#!/usr/bin/env bash
set -e
echo "======================================================================"
echo " R.A.T.E.L. 1.0.0 — Debian / Ubuntu Installer"
echo "======================================================================"
if ! command -v go >/dev/null 2>&1; then
    echo "[!] Go compiler tidak ditemukan. Instal dengan: sudo apt update && sudo apt install -y golang-go"
    exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
    echo "[!] Python3 tidak ditemukan. Instal dengan: sudo apt update && sudo apt install -y python3 python3-venv"
    exit 1
fi
make
echo "[+] Selesai! Jalankan dengan perintah: ./ratel -t target-domain.com"
