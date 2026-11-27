.DEFAULT_GOAL := generate

# build separate iOS archives instead of desktop objects
SDK ?= iphoneos
ARCHS ?= arm64
BUILD_DIR ?= build/$(SDK)
OPENSSL_IOS_PREFIX ?=

deps:
	@test -n "$(OPENSSL_IOS_PREFIX)" || { echo "Set OPENSSL_IOS_PREFIX to OpenSSL 3 built for $(SDK)/$(ARCHS)" >&2; exit 1; }
	cmake -S ../android/app/src/main/cpp -B $(BUILD_DIR) \
	  -DCMAKE_SYSTEM_NAME=iOS -DCMAKE_OSX_SYSROOT=$(SDK) \
	  -DCMAKE_OSX_ARCHITECTURES="$(ARCHS)" -DCMAKE_OSX_DEPLOYMENT_TARGET=16.0 \
	  -DCMAKE_BUILD_TYPE=Release -DOPENSSL_ROOT_DIR="$(OPENSSL_IOS_PREFIX)" \
	  -DOPENSSL_INCLUDE_DIR="$(OPENSSL_IOS_PREFIX)/include" \
	  -DOPENSSL_SSL_LIBRARY="$(OPENSSL_IOS_PREFIX)/lib/libssl.a" \
	  -DOPENSSL_CRYPTO_LIBRARY="$(OPENSSL_IOS_PREFIX)/lib/libcrypto.a" \
	  -DOPENSSL_USE_STATIC_LIBS=TRUE
	cmake --build $(BUILD_DIR) --parallel

generate: deps
	tuist generate --no-open

build: generate
	xcodebuild -workspace QlinqVPN.xcworkspace -scheme QlinqVPN -sdk $(SDK) \
	  OPENSSL_IOS_PREFIX="$(OPENSSL_IOS_PREFIX)" build

clean:
	rm -rf QlinqVPN.xcodeproj QlinqVPN.xcworkspace Derived build

.PHONY: deps generate build clean
