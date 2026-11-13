.PHONY: all build-go install test clean

all: build-go install

build-go:
	@echo "[*] Mengompilasi R.A.T.E.L. Go Engine ke bin/nc-engine..."
	@mkdir -p bin
	cd engine && go mod tidy && go build -ldflags="-s -w" -o ../bin/nc-engine ./cmd/nc-engine
	@echo "[+] Berhasil membangun bin/nc-engine"

install:
	@echo "[*] Menyiapkan isolated Python environment (.venv)..."
	python3 -m venv .venv
	./.venv/bin/pip install --quiet --upgrade pip
	./.venv/bin/pip install --quiet -e .
	@chmod +x ratel install.sh
	@echo "[+] Instalasi R.A.T.E.L. 1.0.0 selesai."

test:
	@echo "[*] Menjalankan pengujian unit keamanan & integrasi..."
	./.venv/bin/python -m unittest discover -s tests -p "test_*.py"

clean:
	@echo "[*] Membersihkan artefak build..."
	rm -rf bin/ .venv/ dist/ build/ *.egg-info src/*.egg-info
