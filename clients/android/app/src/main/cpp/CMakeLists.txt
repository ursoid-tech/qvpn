cmake_minimum_required(VERSION 3.22)
project(qlinq_vpn C)

get_filename_component(QLINQ_VPN_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../../../../.." ABSOLUTE)
set(QLINQ_DIR ${QLINQ_VPN_ROOT}/deps/qlinq)

if(NOT EXISTS "${QLINQ_DIR}/scripts/prepare_picotls.py")
  message(FATAL_ERROR "Missing transport sources in ${QLINQ_DIR}; run make bootstrap-deps")
endif()

find_package(Python3 COMPONENTS Interpreter REQUIRED)
execute_process(
  COMMAND "${Python3_EXECUTABLE}" "${QLINQ_DIR}/scripts/prepare_picotls.py"
  RESULT_VARIABLE _prepare_picotls_rc
)
if(NOT _prepare_picotls_rc EQUAL 0)
  message(FATAL_ERROR "Failed to apply or verify pinned Picotls patch")
endif()

add_custom_target(prepare_picotls
  COMMAND "${Python3_EXECUTABLE}" "${QLINQ_DIR}/scripts/prepare_picotls.py"
  COMMENT "Ensure pinned Picotls patch is applied"
)

set(QUICLY_SRCS
  ${QLINQ_DIR}/deps/quicly/lib/quicly.c
  ${QLINQ_DIR}/deps/quicly/lib/flexicast.c
  ${QLINQ_DIR}/deps/quicly/lib/flexicast_cc_multicast.c
  ${QLINQ_DIR}/deps/quicly/lib/bplus_ranges.c
  ${QLINQ_DIR}/deps/quicly/lib/defaults.c
  ${QLINQ_DIR}/deps/quicly/lib/frame.c
  ${QLINQ_DIR}/deps/quicly/lib/local_cid.c
  ${QLINQ_DIR}/deps/quicly/lib/loss.c
  ${QLINQ_DIR}/deps/quicly/lib/ranges.c
  ${QLINQ_DIR}/deps/quicly/lib/rate.c
  ${QLINQ_DIR}/deps/quicly/lib/recvstate.c
  ${QLINQ_DIR}/deps/quicly/lib/remote_cid.c
  ${QLINQ_DIR}/deps/quicly/lib/sendstate.c
  ${QLINQ_DIR}/deps/quicly/lib/sentmap.c
  ${QLINQ_DIR}/deps/quicly/lib/streambuf.c
  ${QLINQ_DIR}/deps/quicly/lib/cc-cubic.c
  ${QLINQ_DIR}/deps/quicly/lib/cc-pico.c
  ${QLINQ_DIR}/deps/quicly/lib/cc-bbr.c
  ${QLINQ_DIR}/deps/quicly/lib/cc-bbr-engine.c
  ${QLINQ_DIR}/deps/quicly/lib/cc-bbr-sampler.c
  ${QLINQ_DIR}/deps/quicly/deps/picotls/lib/picotls.c
  ${QLINQ_DIR}/deps/quicly/deps/picotls/lib/openssl.c
  ${QLINQ_DIR}/deps/quicly/deps/picotls/lib/pembase64.c
  ${QLINQ_DIR}/deps/quicly/deps/picotls/lib/hpke.c
  ${QLINQ_DIR}/deps/quicly/deps/picotls/lib/asn1.c
)

set(NANORQ_SRCS
  ${QLINQ_DIR}/deps/nanorq/lib/chooser.c
  ${QLINQ_DIR}/deps/nanorq/lib/nanorq_core.c
  ${QLINQ_DIR}/deps/nanorq/lib/ops.c
  ${QLINQ_DIR}/deps/nanorq/lib/params.c
  ${QLINQ_DIR}/deps/nanorq/lib/precode.c
  ${QLINQ_DIR}/deps/nanorq/lib/rand.c
  ${QLINQ_DIR}/deps/nanorq/lib/tuple.c
  ${QLINQ_DIR}/deps/nanorq/lib/uvec.c
  ${QLINQ_DIR}/deps/nanors/rs.c
  ${QLINQ_DIR}/deps/nanors/deps/obl/oblas_common.c
  ${QLINQ_DIR}/deps/nanors/deps/obl/oblas_lite.c
)

set(QLINQ_ENGINE_SRCS
  ${QLINQ_DIR}/src/common/qlinq.c
  ${QLINQ_DIR}/src/common/transport_flexicast.c
  ${QLINQ_DIR}/src/common/transport_flexicast_dispatch.c
  ${QLINQ_DIR}/src/common/transport_flexicast_host.c
  ${QLINQ_DIR}/src/common/transport_repair_policy.c
  ${QLINQ_DIR}/src/common/transport_policy_scheduler.c
  ${QLINQ_DIR}/src/common/cli_parse.c
  ${QLINQ_DIR}/src/common/transport_config.c
  ${QLINQ_DIR}/src/common/transport_egress.c
  ${QLINQ_DIR}/src/common/transport_fec_state.c
  ${QLINQ_DIR}/src/common/transport_memory.c
  ${QLINQ_DIR}/src/common/transport_paths.c
  ${QLINQ_DIR}/src/common/transport_probe.c
  ${QLINQ_DIR}/src/common/transport_protocol.c
  ${QLINQ_DIR}/src/common/transport_publish.c
  ${QLINQ_DIR}/src/common/transport_recovery.c
  ${QLINQ_DIR}/src/common/transport_repair.c
  ${QLINQ_DIR}/src/common/transport_stream.c
  ${QLINQ_DIR}/src/common/transport_subscriptions.c
  ${QLINQ_DIR}/src/common/transport_tls.c
  ${QLINQ_DIR}/src/common/transport_tls_groups.c
  ${QLINQ_DIR}/src/common/transport_tls_state.c
  ${QLINQ_DIR}/src/common/transport_tracks.c
  ${QLINQ_DIR}/src/common/transport_wire.c
  ${QLINQ_DIR}/src/common/transport_drive.c
  ${QLINQ_DIR}/src/common/transport_quicly.c
  ${QLINQ_DIR}/src/common/transport_time.c
  ${QLINQ_DIR}/src/common/transport_poll_host.c
  ${QLINQ_DIR}/src/common/transport_udp.c
  ${QLINQ_DIR}/src/common/ifmon.c
  ${QLINQ_DIR}/src/common/fec.c
)

add_library(qlinq_deps OBJECT ${QUICLY_SRCS} ${NANORQ_SRCS})
add_dependencies(qlinq_deps prepare_picotls)
set_target_properties(qlinq_deps PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_options(qlinq_deps PRIVATE -O3 -std=c11 -w)

if(ANDROID)
  set(QLINQ_VPN_LIBRARY_TYPE SHARED)
  set(QLINQ_VPN_BRIDGE_SOURCE ${CMAKE_CURRENT_LIST_DIR}/qlinq_vpn_jni.c)
else()
  set(QLINQ_VPN_LIBRARY_TYPE STATIC)
endif()

add_library(qlinq_vpn ${QLINQ_VPN_LIBRARY_TYPE}
  ${QLINQ_VPN_BRIDGE_SOURCE}
  ${QLINQ_VPN_ROOT}/src/crypto.c
  ${QLINQ_VPN_ROOT}/src/packet.c
  ${QLINQ_VPN_ROOT}/src/os.c
  ${QLINQ_VPN_ROOT}/src/tunnel.c
  ${QLINQ_ENGINE_SRCS}
  $<TARGET_OBJECTS:qlinq_deps>
)
add_dependencies(qlinq_vpn prepare_picotls)

foreach(tgt qlinq_deps qlinq_vpn)
  target_include_directories(${tgt} PRIVATE
    ${QLINQ_VPN_ROOT}/include
    ${QLINQ_VPN_ROOT}/src
    ${QLINQ_DIR}/src/common
    ${QLINQ_DIR}/deps/nanors
    ${QLINQ_DIR}/deps/nanors/deps/obl
    ${QLINQ_DIR}/deps/nanorq/include
    ${QLINQ_DIR}/deps/nanorq/deps
    ${QLINQ_DIR}/deps/quicly/include
    ${QLINQ_DIR}/deps/quicly/deps/picotls/include
    ${QLINQ_DIR}/deps/quicly/deps/klib
  )
  target_compile_definitions(${tgt} PRIVATE
    _GNU_SOURCE
    _DEFAULT_SOURCE
    QUICLY_HAVE_FLEXICAST=1
    QUICLY_LOCAL_ACTIVE_CONNECTION_ID_LIMIT=8
  )
endforeach()

target_compile_options(qlinq_vpn PRIVATE -O2 -std=c11 -Wall -Wextra)

find_package(openssl QUIET CONFIG)
if(openssl_FOUND)
  target_link_libraries(qlinq_deps PRIVATE openssl::crypto openssl::ssl)
  target_link_libraries(qlinq_vpn PRIVATE openssl::ssl openssl::crypto)
else()
  find_package(OpenSSL 3.0 REQUIRED)
  target_include_directories(qlinq_deps PRIVATE ${OPENSSL_INCLUDE_DIR})
  target_include_directories(qlinq_vpn PRIVATE ${OPENSSL_INCLUDE_DIR})
  target_link_libraries(qlinq_vpn PRIVATE OpenSSL::SSL OpenSSL::Crypto)
endif()

if(ANDROID)
  find_library(log-lib log REQUIRED)
  target_link_libraries(qlinq_vpn PRIVATE ${log-lib} m dl)
else()
  set_target_properties(qlinq_vpn PROPERTIES OUTPUT_NAME qlinq-vpn)
  target_link_libraries(qlinq_vpn PRIVATE m)
endif()
