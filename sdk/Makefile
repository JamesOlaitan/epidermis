SWIFT_FLAGS ?=

.PHONY: install test test-server test-ios test-zoom

install:
	npm --prefix server ci --ignore-scripts
	npm --prefix examples/zoom ci --ignore-scripts

test: test-server test-ios test-zoom

test-server:
	npm --prefix server test

test-ios:
	$(MAKE) -C ../wallet build
	swift test --package-path ios/EpidermisSDK --disable-xctest $(SWIFT_FLAGS)

test-zoom:
	$(MAKE) -C ../services build
	npm --prefix server run build
	npm --prefix examples/zoom test
