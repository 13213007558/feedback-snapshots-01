.PHONY: all cython ext doc clean test docker-build-env release audit-test audit-verify

AUDIT_PY := $(shell test -x .venv/bin/python && echo .venv/bin/python || echo python3)

audit-test:
	$(AUDIT_PY) -m pytest test/test_audit_snapshot.py -o addopts="" -q

audit-verify:
	$(AUDIT_PY) verify/audit_acceptance.py --scale full

all: cython ext

cython:
	cython --version
	cython --cplus --fast-fail --annotate plyvel/_plyvel.pyx

ext: cython
	python setup.py build_ext --inplace --force

doc:
	python setup.py build_sphinx
	@echo
	@echo Generated documentation: "file://"$$(readlink -f doc/build/html/index.html)
	@echo

clean:
	python setup.py clean
	$(RM) plyvel/_plyvel.cpp plyvel/_plyvel*.so
	$(RM) -r testdb/
	$(RM) -r doc/build/
	$(RM) -r plyvel.egg-info/
	find . -name '*.py[co]' -delete
	find . -name __pycache__ -delete

test: ext
	pytest

docker-build-env:
	docker build -t plyvel-build .

release: docker-build-env
	CIBW_BUILD='cp3*-manylinux_x86_64' \
	CIBW_SKIP='cp36-manylinux_x86_64' \
	CIBW_MANYLINUX_X86_64_IMAGE=plyvel-build \
	CIBW_BEFORE_BUILD=scripts/cibuildwheel-before-build.sh \
	CIBW_PLATFORM=linux \
	cibuildwheel --output-dir dist
