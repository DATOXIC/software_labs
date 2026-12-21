VENV := .venv
PY   := $(VENV)/bin/python3
PIP  := $(VENV)/bin/pip

.PHONY: setup run clean

setup:
	chmod +x guessing-game-2-vuln guessing-game-2-ld-linux.so.2 guessing-game-2-libc.so.6
	ln -sf guessing-game-2-libc.so.6 libc.so.6
	python3 -m venv $(VENV)
	$(PIP) install --upgrade pip
	$(PIP) install pwntools

run:
	$(PY) exploit.py

clean:
	rm -rf $(VENV)
