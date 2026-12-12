.PHONY: all nodump selftest clean

all: nodump

nodump:
	@mkdir -p bin
	cc -O2 -o bin/nodump scripts/nodump.c

selftest: nodump
	bash selftest.sh

clean:
	rm -f bin/nodump examples/*/.ledger.sqlite examples/*/found.bin
	rm -rf pwnkit/__pycache__