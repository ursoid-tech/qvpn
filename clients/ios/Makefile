.DEFAULT_GOAL := generate

ROOT_DIR := ../..

deps:
	$(MAKE) -C $(ROOT_DIR)/deps/qlinq CODEC_TARGET=portable WITH_FUSION=0 libqlinq.a
	$(MAKE) -C $(ROOT_DIR) libqlinq-vpn.a

generate: deps
	tuist generate --no-open

build: generate
	xcodebuild -workspace QlinqVPN.xcworkspace -scheme QlinqVPN -sdk iphoneos build

clean:
	rm -rf QlinqVPN.xcodeproj QlinqVPN.xcworkspace Derived

.PHONY: deps generate build clean
