# Note: Intended to be run as "make run-blackbox-tests" or "make run-blackbox-ci"
#       Makefile target installs & checks all necessary tooling
#       Extra tools that are not covered in Makefile target needs to be added in verify_prerequisites()
#
# Verifies the TLS protocol versions, cipher suites and key exchange groups (including hybrid
# post-quantum ML-KEM groups) that zot negotiates with FIPS 140-3 mode off, on and only.
# Each mode runs one zot with an RSA certificate and one with an ECDSA certificate.
# Clients are never FIPS restricted, so rejections below are enforced by the server.

load helpers_zot
load ../port_helper

FIPS_MODES=(off on only)
KEY_TYPES=(rsa ecdsa)

function verify_prerequisites() {
    local tool
    for tool in curl openssl go jq nc; do
        if ! command -v "${tool}" >/dev/null 2>&1; then
            echo "you need to install ${tool} as a prerequisite to running the tests" >&3
            return 1
        fi
    done

    if [ ! -x "${ZOT_PATH}" ]; then
        echo "you need to build ${ZOT_PATH} before running the tests" >&3
        return 1
    fi
}

function generate_cert() {
    local key_type=${1}
    local cert_path=${2}
    local key_path=${3}
    local key_args=(-newkey rsa:2048)

    if [ "${key_type}" = ecdsa ]; then
        key_args=(-newkey ec -pkeyopt ec_paramgen_curve:P-256)
    fi

    openssl req -x509 "${key_args[@]}" -keyout "${key_path}" -out "${cert_path}" -days 1 -nodes \
        -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1" 2>/dev/null
}

function start_zot() {
    local mode=${1}
    local key_type=${2}
    local name=${mode}-${key_type}
    local dir=${BATS_FILE_TMPDIR}/${name}
    local zot_port

    mkdir -p "${dir}/root"
    generate_cert "${key_type}" "${dir}/server.cert" "${dir}/server.key"

    # Allocate and bind one server at a time so concurrent allocations cannot collide.
    zot_port=$(get_free_port_for_service "zot")
    echo "${zot_port}" > "${BATS_FILE_TMPDIR}/${name}.port"

    cat > "${dir}/config.json" <<EOF
{
  "distSpecVersion": "1.1.1",
  "storage": { "rootDirectory": "${dir}/root" },
  "http": {
    "address": "127.0.0.1",
    "port": "${zot_port}",
    "tls": { "cert": "${dir}/server.cert", "key": "${dir}/server.key" }
  },
  "log": { "level": "debug", "output": "${dir}/zot.log" }
}
EOF

    GODEBUG="fips140=${mode}" zot_serve "${ZOT_PATH}" "${dir}/config.json"

    local attempt
    for attempt in $(seq 1 100); do
        curl -fsk --max-time 2 "https://127.0.0.1:${zot_port}/v2/" >/dev/null 2>&1 && return 0
        sleep 0.2
    done

    echo "zot (${name}) did not start" >&3
    cat "${dir}/zot.log" >&3 2>/dev/null || true
    return 1
}

function zot_addr() {
    echo "127.0.0.1:$(cat "${BATS_FILE_TMPDIR}/${1}-${2}.port")"
}

# Runs one openssl handshake against the zot for <mode> <key_type> with extra s_client args.
# Prints the s_client output and succeeds only if the handshake was established.
function openssl_handshake() {
    local mode=${1}
    local key_type=${2}
    shift 2

    local output
    output=$(openssl s_client -connect "$(zot_addr "${mode}" "${key_type}")" -brief -no_ticket "$@" \
        </dev/null 2>&1)
    echo "${output}"
    echo "${output}" | grep -q "CONNECTION ESTABLISHED"
}

# Asserts that a handshake succeeds (expected=1) or fails (expected=0). On success the
# negotiated parameter must match <match> when given.
function expect_openssl() {
    local expected=${1}
    local match=${2}
    local mode=${3}
    local key_type=${4}
    shift 4

    local output rc=0
    output=$(openssl_handshake "${mode}" "${key_type}" "$@") || rc=$?

    if [ "${expected}" = 1 ]; then
        if [ "${rc}" -ne 0 ] || { [ -n "${match}" ] && ! echo "${output}" | grep -qF "${match}"; }; then
            echo "FAIL fips140=${mode} ${key_type} openssl $* : expected success (${match})"
            echo "${output}"
            return 1
        fi
    elif [ "${rc}" -eq 0 ]; then
        echo "FAIL fips140=${mode} ${key_type} openssl $* : expected rejection"
        echo "${output}"
        return 1
    fi

    echo "ok   fips140=${mode} ${key_type} openssl $* : $([ "${expected}" = 1 ] && echo accepted || echo rejected)"
}

function expect_probe() {
    local expected=${1}
    local mode=${2}
    local version=${3}
    local group=${4}

    local output rc=0
    output=$(env -u GODEBUG "${BATS_FILE_TMPDIR}/tlsprobe" -addr "$(zot_addr "${mode}" rsa)" \
        -version "${version}" ${group:+-group "${group}"} 2>&1) || rc=$?

    if [ "${expected}" = 1 ]; then
        if [ "${rc}" -ne 0 ] || { [ -n "${group}" ] && ! grep -qF "group=${group} " <<< "${output}"; }; then
            echo "FAIL fips140=${mode} tlsprobe TLS ${version} group ${group:-default}: expected ${group:-success}"
            echo "${output}"
            return 1
        fi
    elif [ "${rc}" -eq 0 ]; then
        echo "FAIL fips140=${mode} tlsprobe TLS ${version} group ${group}: expected rejection"
        echo "${output}"
        return 1
    fi

    echo "ok   fips140=${mode} tlsprobe TLS ${version} group ${group:-default}: ${output}"
}

# Selects the expected outcome for the current mode from "<non-fips> <fips>" columns.
function expected_for_mode() {
    local mode=${1}
    local non_fips=${2}
    local fips=${3}

    if [ "${mode}" = off ]; then echo "${non_fips}"; else echo "${fips}"; fi
}

function check_fips_logged() {
    local mode=${1}
    local key_type
    for key_type in "${KEY_TYPES[@]}"; do
        local log=${BATS_FILE_TMPDIR}/${mode}-${key_type}/zot.log
        local expected=0
        if [ "${mode}" = off ]; then expected=1; fi

        run grep -q "fips140 is currently enabled" "${log}"
        if [ "$status" -ne "${expected}" ]; then
            echo "FAIL fips140=${mode} ${key_type}: expected grep status ${expected}, got ${status}: ${output}"
            return 1
        fi
    done
}

function check_protocol_versions() {
    local mode=${1}
    local key_type failed=0
    for key_type in "${KEY_TYPES[@]}"; do
        expect_openssl 0 "" "${mode}" "${key_type}" -tls1 -cipher 'DEFAULT:@SECLEVEL=0' || failed=1
        expect_openssl 0 "" "${mode}" "${key_type}" -tls1_1 -cipher 'DEFAULT:@SECLEVEL=0' || failed=1
        expect_openssl 1 "Protocol version: TLSv1.2" "${mode}" "${key_type}" -tls1_2 || failed=1
        expect_openssl 1 "Protocol version: TLSv1.3" "${mode}" "${key_type}" -tls1_3 || failed=1

        run curl -sk --tlsv1.2 --tls-max 1.2 -o /dev/null -w '%{http_code}' "https://$(zot_addr "${mode}" "${key_type}")/v2/"
        [ "$output" = 200 ] || { echo "FAIL ${mode} ${key_type} registry over TLS 1.2: ${output}"; failed=1; }
        run curl -sk --tlsv1.3 -o /dev/null -w '%{http_code}' "https://$(zot_addr "${mode}" "${key_type}")/v2/"
        [ "$output" = 200 ] || { echo "FAIL ${mode} ${key_type} registry over TLS 1.3: ${output}"; failed=1; }
    done

    return ${failed}
}

function check_tls12_ciphers() {
    local mode=${1}
    local failed=0
    # cipher (OpenSSL name), certificate key type, expected non-FIPS, expected FIPS
    local ciphers=(
        "ECDHE-ECDSA-AES128-GCM-SHA256 ecdsa 1 1"
        "ECDHE-ECDSA-AES256-GCM-SHA384 ecdsa 1 1"
        "ECDHE-ECDSA-CHACHA20-POLY1305 ecdsa 1 0"
        "ECDHE-ECDSA-AES128-SHA256 ecdsa 0 0"
        "ECDHE-ECDSA-AES128-SHA ecdsa 0 0"
        "ECDHE-ECDSA-AES256-SHA ecdsa 0 0"
        "ECDHE-RSA-AES128-GCM-SHA256 rsa 1 1"
        "ECDHE-RSA-AES256-GCM-SHA384 rsa 1 1"
        "ECDHE-RSA-CHACHA20-POLY1305 rsa 1 0"
        "ECDHE-RSA-AES128-SHA256 rsa 0 0"
        "ECDHE-RSA-AES128-SHA rsa 0 0"
        "ECDHE-RSA-AES256-SHA rsa 0 0"
        "AES128-GCM-SHA256 rsa 0 0"
        "AES256-GCM-SHA384 rsa 0 0"
        "AES128-SHA rsa 0 0"
        "AES256-SHA rsa 0 0"
    )

    local entry cipher key_type non_fips fips
    for entry in "${ciphers[@]}"; do
        read -r cipher key_type non_fips fips <<< "${entry}"
        if ! openssl ciphers "${cipher}:@SECLEVEL=0" >/dev/null 2>&1; then
            echo "skip openssl does not support ${cipher}"
            continue
        fi
        expect_openssl "$(expected_for_mode "${mode}" "${non_fips}" "${fips}")" "Ciphersuite: ${cipher}" \
            "${mode}" "${key_type}" -tls1_2 -cipher "${cipher}:@SECLEVEL=0" || failed=1
    done

    return ${failed}
}

function check_tls13_ciphers() {
    local mode=${1}
    local failed=0
    local ciphers=(
        "TLS_AES_128_GCM_SHA256 1 1"
        "TLS_AES_256_GCM_SHA384 1 1"
        "TLS_CHACHA20_POLY1305_SHA256 1 0"
    )

    local entry cipher non_fips fips key_type
    for entry in "${ciphers[@]}"; do
        read -r cipher non_fips fips <<< "${entry}"
        for key_type in "${KEY_TYPES[@]}"; do
            expect_openssl "$(expected_for_mode "${mode}" "${non_fips}" "${fips}")" "Ciphersuite: ${cipher}" \
                "${mode}" "${key_type}" -tls1_3 -ciphersuites "${cipher}" || failed=1
        done
    done

    return ${failed}
}

function check_classical_groups() {
    local mode=${1}
    local failed=0
    local groups=("X25519 1 0" "P-256 1 1" "P-384 1 1" "P-521 1 1")

    local entry group non_fips fips version
    for entry in "${groups[@]}"; do
        read -r group non_fips fips <<< "${entry}"
        for version in -tls1_2 -tls1_3; do
            expect_openssl "$(expected_for_mode "${mode}" "${non_fips}" "${fips}")" "" \
                "${mode}" rsa "${version}" -groups "${group}" || failed=1
        done
    done

    return ${failed}
}

# Go's default server key exchanges: hybrid ML-KEM groups are FIPS-approved, X25519 is not and
# standalone MLKEM1024 is not enabled by default.
TLS13_GROUPS=(
    "X25519MLKEM768 1 1"
    "SecP256r1MLKEM768 1 1"
    "SecP384r1MLKEM1024 1 1"
    "MLKEM1024 0 0"
    "X25519 1 0"
    "P-256 1 1"
    "P-384 1 1"
    "P-521 1 1"
)

function check_tls13_groups() {
    local mode=${1}
    local failed=0

    local entry group non_fips fips
    for entry in "${TLS13_GROUPS[@]}"; do
        read -r group non_fips fips <<< "${entry}"
        expect_probe "$(expected_for_mode "${mode}" "${non_fips}" "${fips}")" "${mode}" 1.3 "${group}" || failed=1
    done

    # With no restrictions the hybrid post-quantum key exchange must be negotiated.
    run env -u GODEBUG "${BATS_FILE_TMPDIR}/tlsprobe" -addr "$(zot_addr "${mode}" rsa)" -version 1.3
    if [ "${status}" -ne 0 ] || ! grep -qF "group=X25519MLKEM768 " <<< "${output}"; then
        echo "FAIL default group: ${output}"
        failed=1
    fi

    return ${failed}
}

function check_pq_groups_openssl() {
    local mode=${1}
    local failed=0

    if ! openssl list -tls-groups -tls1_3 2>/dev/null | grep -qF "X25519MLKEM768"; then
        skip "openssl $(openssl version | awk '{print $2}') does not support hybrid ML-KEM TLS groups"
    fi

    local entry group non_fips fips key_type
    for entry in "${TLS13_GROUPS[@]}"; do
        read -r group non_fips fips <<< "${entry}"
        for key_type in "${KEY_TYPES[@]}"; do
            expect_openssl "$(expected_for_mode "${mode}" "${non_fips}" "${fips}")" "" \
                "${mode}" "${key_type}" -tls1_3 -groups "${group}" || failed=1
        done
    done

    return ${failed}
}

# Builds a minimal Go TLS client used to offer exactly one key exchange group, since the
# OpenSSL shipped on CI runners (3.0) lacks the hybrid ML-KEM groups.
function build_tlsprobe() {
    local src=${BATS_FILE_TMPDIR}/tlsprobe.go
    cat > "${src}" <<'GOEOF'
// tlsprobe performs a single TLS handshake restricted to one protocol version and one key
// exchange group (including hybrid post-quantum groups that older OpenSSL releases lack),
// then prints the negotiated parameters. It exits non-zero if the handshake fails.
//
// Usage: tlsprobe -addr 127.0.0.1:8080 -version 1.3 -group X25519MLKEM768
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"net"
	"os"
	"time"
)

var groups = map[string]tls.CurveID{
	"X25519MLKEM768":     tls.X25519MLKEM768,
	"SecP256r1MLKEM768":  tls.SecP256r1MLKEM768,
	"SecP384r1MLKEM1024": tls.SecP384r1MLKEM1024,
	"MLKEM1024":          tls.MLKEM1024,
	"X25519":             tls.X25519,
	"P-256":              tls.CurveP256,
	"P-384":              tls.CurveP384,
	"P-521":              tls.CurveP521,
}

var versions = map[string]uint16{
	"1.2": tls.VersionTLS12,
	"1.3": tls.VersionTLS13,
}

func main() {
	addr := flag.String("addr", "", "server host:port")
	version := flag.String("version", "1.3", "TLS version: 1.2 or 1.3")
	group := flag.String("group", "", "key exchange group (empty for Go defaults)")
	flag.Parse()

	tlsVersion, ok := versions[*version]
	if *addr == "" || !ok {
		flag.Usage()
		os.Exit(2)
	}

	conf := &tls.Config{
		MinVersion:         tlsVersion,
		MaxVersion:         tlsVersion,
		InsecureSkipVerify: true, //nolint:gosec // probing test servers with self-signed certificates
	}

	if *group != "" {
		curve, ok := groups[*group]
		if !ok {
			fmt.Fprintf(os.Stderr, "unknown group %q\n", *group)
			os.Exit(2)
		}

		conf.CurvePreferences = []tls.CurveID{curve}
	}

	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", *addr, conf)
	if err != nil {
		fmt.Fprintf(os.Stderr, "handshake failed: %v\n", err)
		os.Exit(1)
	}
	defer conn.Close()

	state := conn.ConnectionState()
	groupName := state.CurveID.String()
	for name, id := range groups {
		if id == state.CurveID {
			groupName = name
			break
		}
	}

	fmt.Printf("version=%s group=%s cipher=%s\n",
		tls.VersionName(state.Version), groupName, tls.CipherSuiteName(state.CipherSuite))
}
GOEOF
    (cd "${BATS_FILE_TMPDIR}" && GOWORK=off GOFLAGS= go build -o "${BATS_FILE_TMPDIR}/tlsprobe" "${src}")
}

function setup_file() {
    if ! verify_prerequisites; then
        exit 1
    fi

    build_tlsprobe

    local mode key_type
    for mode in "${FIPS_MODES[@]}"; do
        for key_type in "${KEY_TYPES[@]}"; do
            start_zot "${mode}" "${key_type}"
        done
    done
}

function teardown_file() {
    zot_stop_all
}

@test "fips140=off: zot does not report FIPS mode" {
    check_fips_logged off
}

@test "fips140=on: zot reports FIPS mode" {
    check_fips_logged on
}

@test "fips140=only: zot reports FIPS mode" {
    check_fips_logged only
}

@test "fips140=off: only TLS 1.2 and TLS 1.3 are accepted" {
    check_protocol_versions off
}

@test "fips140=on: only TLS 1.2 and TLS 1.3 are accepted" {
    check_protocol_versions on
}

@test "fips140=only: only TLS 1.2 and TLS 1.3 are accepted" {
    check_protocol_versions only
}

@test "fips140=off: TLS 1.2 cipher suites" {
    check_tls12_ciphers off
}

@test "fips140=on: TLS 1.2 cipher suites" {
    check_tls12_ciphers on
}

@test "fips140=only: TLS 1.2 cipher suites" {
    check_tls12_ciphers only
}

@test "fips140=off: TLS 1.3 cipher suites" {
    check_tls13_ciphers off
}

@test "fips140=on: TLS 1.3 cipher suites" {
    check_tls13_ciphers on
}

@test "fips140=only: TLS 1.3 cipher suites" {
    check_tls13_ciphers only
}

@test "fips140=off: classical ECDHE groups (TLS 1.2 and TLS 1.3)" {
    check_classical_groups off
}

@test "fips140=on: classical ECDHE groups (TLS 1.2 and TLS 1.3)" {
    check_classical_groups on
}

@test "fips140=only: classical ECDHE groups (TLS 1.2 and TLS 1.3)" {
    check_classical_groups only
}

@test "fips140=off: TLS 1.3 key exchange groups including post-quantum" {
    check_tls13_groups off
}

@test "fips140=on: TLS 1.3 key exchange groups including post-quantum" {
    check_tls13_groups on
}

@test "fips140=only: TLS 1.3 key exchange groups including post-quantum" {
    check_tls13_groups only
}

@test "fips140=off: post-quantum key exchange groups with openssl" {
    check_pq_groups_openssl off
}

@test "fips140=on: post-quantum key exchange groups with openssl" {
    check_pq_groups_openssl on
}

@test "fips140=only: post-quantum key exchange groups with openssl" {
    check_pq_groups_openssl only
}
