# Note: Intended to be run as "make run-blackbox-tests" or "make run-blackbox-ci"
#       Makefile target installs & checks all necessary tooling
#       Extra tools that are not covered in Makefile target needs to be added in verify_prerequisites()

load helpers_zot
load helpers_wait
load ../port_helper

function verify_prerequisites() {
    if [ ! $(command -v curl) ]; then
        echo "you need to install curl as a prerequisite to running the tests" >&3
        return 1
    fi

    if [ ! $(command -v jq) ]; then
        echo "you need to install jq as a prerequisite to running the tests" >&3
        return 1
    fi

    if [ ! $(command -v cosign) ]; then
        echo "you need to install cosign as a prerequisite to running the tests" >&3
        return 1
    fi

    return 0
}

function setup_file() {
    export COSIGN_PASSWORD=""

    # Verify prerequisites are available
    if ! verify_prerequisites; then
        exit 1
    fi

    # Download test data to folder common for the entire suite, not just this file
    skopeo --insecure-policy copy --format=oci docker://ghcr.io/project-zot/golang:1.20 oci:${TEST_DATA_DIR}/golang:1.20
    # A second, distinct image used to mutate an upstream tag in the manifestCheckInterval test
    skopeo --insecure-policy copy --format=oci docker://ghcr.io/project-zot/test-images/busybox:1.36 oci:${TEST_DATA_DIR}/busybox:1.36
    # Setup zot server
    local zot_sync_per_root_dir=${BATS_FILE_TMPDIR}/zot-per
    local zot_sync_ondemand_root_dir=${BATS_FILE_TMPDIR}/zot-ondemand
    local zot_sync_interval_root_dir=${BATS_FILE_TMPDIR}/zot-interval
    local zot_sync_platforms_root_dir=${BATS_FILE_TMPDIR}/zot-platforms
    local zot_sync_ondemand_bg_root_dir=${BATS_FILE_TMPDIR}/zot-ondemand-bg

    local zot_sync_per_config_file=${BATS_FILE_TMPDIR}/zot_sync_per_config.json
    local zot_sync_ondemand_config_file=${BATS_FILE_TMPDIR}/zot_sync_ondemand_config.json
    local zot_sync_interval_config_file=${BATS_FILE_TMPDIR}/zot_sync_interval_config.json
    local zot_sync_platforms_config_file=${BATS_FILE_TMPDIR}/zot_sync_platforms_config.json
    local zot_sync_ondemand_bg_config_file=${BATS_FILE_TMPDIR}/zot_sync_ondemand_bg_config.json

    local zot_minimal_root_dir=${BATS_FILE_TMPDIR}/zot-minimal
    local zot_minimal_config_file=${BATS_FILE_TMPDIR}/zot_minimal_config.json

    local oci_data_dir=${BATS_FILE_TMPDIR}/oci
    mkdir -p ${zot_sync_per_root_dir}
    mkdir -p ${zot_sync_ondemand_root_dir}
    mkdir -p ${zot_sync_interval_root_dir}
    mkdir -p ${zot_sync_platforms_root_dir}
    mkdir -p ${zot_sync_ondemand_bg_root_dir}
    mkdir -p ${zot_minimal_root_dir}
    mkdir -p ${oci_data_dir}
    zot_port1=$(get_free_port_for_service "zot1")
    echo ${zot_port1} > ${BATS_FILE_TMPDIR}/zot.port1
    zot_port2=$(get_free_port_for_service "zot2")
    echo ${zot_port2} > ${BATS_FILE_TMPDIR}/zot.port2
    zot_port3=$(get_free_port_for_service "zot3")
    echo ${zot_port3} > ${BATS_FILE_TMPDIR}/zot.port3
    zot_port4=$(get_free_port_for_service "zot4")
    echo ${zot_port4} > ${BATS_FILE_TMPDIR}/zot.port4
    zot_port5=$(get_free_port_for_service "zot5")
    echo ${zot_port5} > ${BATS_FILE_TMPDIR}/zot.port5
    zot_port6=$(get_free_port_for_service "zot6")
    echo ${zot_port6} > ${BATS_FILE_TMPDIR}/zot.port6

    cat >${zot_sync_per_config_file} <<EOF
{
    "distSpecVersion": "1.1.1",
    "storage": {
        "rootDirectory": "${zot_sync_per_root_dir}"
    },
    "http": {
        "address": "0.0.0.0",
        "port": "${zot_port1}"
    },
    "log": {
        "level": "debug",
        "output": "${BATS_FILE_TMPDIR}/zot-per.log"
    },
    "extensions": {
        "sync": {
            "registries": [
                {
                    "urls": [
                        "http://localhost:${zot_port3}"
                    ],
                    "onDemand": false,
                    "tlsVerify": false,
                    "PollInterval": "10s",
                    "disableHTTP2": true,
                    "maxIdleConnsPerHost": 20,
                    "content": [
                        {
                            "prefix": "**"
                        }
                    ]
                }
            ]
        }
    }
}
EOF

    cat >${zot_sync_ondemand_config_file} <<EOF
{
    "distSpecVersion": "1.1.1",
    "storage": {
        "rootDirectory": "${zot_sync_ondemand_root_dir}"
    },
    "http": {
        "address": "0.0.0.0",
        "port": "${zot_port2}"
    },
    "log": {
        "level": "debug",
        "output": "${BATS_FILE_TMPDIR}/zot-ondemand.log"
    },
    "extensions": {
        "sync": {
            "registries": [
                {
                    "urls": [
                        "http://localhost:${zot_port3}"
                    ],
                    "onDemand": true,
                    "tlsVerify": false,
                    "exclude": [
                        "local/**"
                    ],
                    "content": [
                        {
                            "prefix": "**"
                        }
                    ]
                }
            ]
        }
    }
}
EOF
    cat >${zot_minimal_config_file} <<EOF
{
    "distSpecVersion": "1.1.1",
    "storage": {
        "rootDirectory": "${zot_minimal_root_dir}"
    },
    "http": {
        "address": "0.0.0.0",
        "port": "${zot_port3}"
    },
    "log": {
        "level": "debug",
        "output": "${BATS_FILE_TMPDIR}/zot-minimal.log"
    }
}
EOF
    cat >${zot_sync_interval_config_file} <<EOF
{
    "distSpecVersion": "1.1.1",
    "storage": {
        "rootDirectory": "${zot_sync_interval_root_dir}"
    },
    "http": {
        "address": "0.0.0.0",
        "port": "${zot_port4}"
    },
    "log": {
        "level": "debug",
        "output": "${BATS_FILE_TMPDIR}/zot-interval.log"
    },
    "extensions": {
        "sync": {
            "registries": [
                {
                    "urls": [
                        "http://localhost:${zot_port3}"
                    ],
                    "onDemand": true,
                    "tlsVerify": false,
                    "manifestCheckInterval": "30s",
                    "content": [
                        {
                            "prefix": "**"
                        }
                    ]
                }
            ]
        }
    }
}
EOF
    cat >${zot_sync_platforms_config_file} <<EOF
{
    "distSpecVersion": "1.1.1",
    "storage": {
        "rootDirectory": "${zot_sync_platforms_root_dir}"
    },
    "http": {
        "address": "0.0.0.0",
        "port": "${zot_port5}"
    },
    "log": {
        "level": "debug",
        "output": "${BATS_FILE_TMPDIR}/zot-platforms.log"
    },
    "extensions": {
        "sync": {
            "registries": [
                {
                    "urls": [
                        "http://localhost:${zot_port3}"
                    ],
                    "onDemand": false,
                    "tlsVerify": false,
                    "PollInterval": "10s",
                    "platforms": ["linux/amd64"],
                    "content": [
                        {
                            "prefix": "busybox-filtered"
                        }
                    ]
                }
            ]
        }
    }
}
EOF
    cat >${zot_sync_ondemand_bg_config_file} <<EOF
{
    "distSpecVersion": "1.1.1",
    "storage": {
        "rootDirectory": "${zot_sync_ondemand_bg_root_dir}"
    },
    "http": {
        "address": "0.0.0.0",
        "port": "${zot_port6}"
    },
    "log": {
        "level": "debug",
        "output": "${BATS_FILE_TMPDIR}/zot-ondemand-bg.log"
    },
    "extensions": {
        "sync": {
            "registries": [
                {
                    "urls": [
                        "http://localhost:${zot_port3}"
                    ],
                    "onDemand": true,
                    "onDemandInBackground": true,
                    "tlsVerify": false,
                    "content": [
                        {
                            "prefix": "**"
                        }
                    ]
                }
            ]
        }
    }
}
EOF
    git -C ${BATS_FILE_TMPDIR} clone https://github.com/project-zot/helm-charts.git

    zot_serve ${ZOT_MINIMAL_PATH} ${zot_minimal_config_file}
    wait_zot_reachable ${zot_port3}

    zot_serve ${ZOT_PATH} ${zot_sync_per_config_file}
    wait_zot_reachable ${zot_port1}

    zot_serve ${ZOT_PATH} ${zot_sync_ondemand_config_file}
    wait_zot_reachable ${zot_port2}

    zot_serve ${ZOT_PATH} ${zot_sync_interval_config_file}
    wait_zot_reachable ${zot_port4}

    zot_serve ${ZOT_PATH} ${zot_sync_platforms_config_file}
    wait_zot_reachable ${zot_port5}

    zot_serve ${ZOT_PATH} ${zot_sync_ondemand_bg_config_file}
    wait_zot_reachable ${zot_port6}
}

# Print zot logs only when a test fails (see dump_zot_logs_on_failure).
function teardown() {
    dump_zot_logs_on_failure \
        "${BATS_FILE_TMPDIR}/zot-minimal.log" \
        "${BATS_FILE_TMPDIR}/zot-per.log" \
        "${BATS_FILE_TMPDIR}/zot-ondemand.log" \
        "${BATS_FILE_TMPDIR}/zot-interval.log" \
        "${BATS_FILE_TMPDIR}/zot-platforms.log" \
        "${BATS_FILE_TMPDIR}/zot-ondemand-bg.log"
}

function teardown_file() {
    zot_stop_all
    run rm -rf ${HOME}/.config/notation
}

# sync image
@test "sync golang image periodically" {
    zot_port1=`cat ${BATS_FILE_TMPDIR}/zot.port1`
    zot_port3=`cat ${BATS_FILE_TMPDIR}/zot.port3`
    run skopeo --insecure-policy copy --dest-tls-verify=false \
        oci:${TEST_DATA_DIR}/golang:1.20 \
        docker://127.0.0.1:${zot_port3}/golang:1.20
    [ "$status" -eq 0 ]
    run curl http://127.0.0.1:${zot_port3}/v2/_catalog
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.repositories[]') = '"golang"' ]
    run curl http://127.0.0.1:${zot_port1}/v2/_catalog
    run curl http://127.0.0.1:${zot_port3}/v2/golang/tags/list
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.tags[]') = '"1.20"' ]

    run sleep 20s

    run curl http://127.0.0.1:${zot_port1}/v2/_catalog
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.repositories[]') = '"golang"' ]

    run curl http://127.0.0.1:${zot_port1}/v2/golang/tags/list
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.tags[]') = '"1.20"' ]
}

@test "sync golang image ondemand" {
    zot_port2=`cat ${BATS_FILE_TMPDIR}/zot.port2`
    zot_port3=`cat ${BATS_FILE_TMPDIR}/zot.port3`
    run skopeo --insecure-policy copy --dest-tls-verify=false \
        oci:${TEST_DATA_DIR}/golang:1.20 \
        docker://127.0.0.1:${zot_port3}/golang:1.20
    [ "$status" -eq 0 ]
    run curl http://127.0.0.1:${zot_port3}/v2/_catalog
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.repositories[]') = '"golang"' ]

    # sync golang on demand
    run curl http://127.0.0.1:${zot_port2}/v2/golang/manifests/1.20
    [ "$status" -eq 0 ]

    run curl http://127.0.0.1:${zot_port3}/v2/golang/tags/list
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.tags[]') = '"1.20"' ]

    run curl http://127.0.0.1:${zot_port2}/v2/_catalog
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.repositories[]') = '"golang"' ]

    run curl http://127.0.0.1:${zot_port2}/v2/golang/tags/list
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.tags[]') = '"1.20"' ]
}

# onDemandInBackground: first miss returns 404 while sync runs in the background;
# a later request is served from local storage once sync completes.
@test "sync golang image ondemand in background" {
    zot_port3=`cat ${BATS_FILE_TMPDIR}/zot.port3`
    zot_port6=`cat ${BATS_FILE_TMPDIR}/zot.port6`

    run skopeo --insecure-policy copy --dest-tls-verify=false \
        oci:${TEST_DATA_DIR}/golang:1.20 \
        docker://127.0.0.1:${zot_port3}/bg-golang:1.20
    [ "$status" -eq 0 ]

    upstream_digest=$(manifest_digest http://127.0.0.1:${zot_port3}/v2/bg-golang/manifests/1.20)
    [ -n "${upstream_digest}" ]

    # first request must not wait for sync — behave like sync disabled
    http_code=$(curl -s -o /dev/null -w "%{http_code}" \
        -H "Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json" \
        http://127.0.0.1:${zot_port6}/v2/bg-golang/manifests/1.20)
    [ "${http_code}" = "404" ]

    # background sync should populate local storage
    retry_until_success 60 1 curl -sf \
        -H "Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json" \
        http://127.0.0.1:${zot_port6}/v2/bg-golang/manifests/1.20

    run curl http://127.0.0.1:${zot_port6}/v2/_catalog
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.repositories[]') = '"bg-golang"' ]

    run curl http://127.0.0.1:${zot_port6}/v2/bg-golang/tags/list
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.tags[]') = '"1.20"' ]

    downstream_digest=$(manifest_digest http://127.0.0.1:${zot_port6}/v2/bg-golang/manifests/1.20)
    [ "${downstream_digest}" = "${upstream_digest}" ]

    # full image (blobs) must be present for a client pull
    run skopeo --insecure-policy copy --src-tls-verify=false \
        docker://127.0.0.1:${zot_port6}/bg-golang:1.20 \
        oci:${BATS_FILE_TMPDIR}/bg-golang-copy:1.20
    [ "$status" -eq 0 ]
}

# returns the manifest digest a registry serves for repo:reference on stdout
function manifest_digest() {
    local url=$1
    curl -s -D - -o /dev/null \
        -H "Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json" \
        "${url}" | grep -i "docker-content-digest" | tr -d '\r' | awk '{print $2}'
}

# manifestCheckInterval: within the interval a locally-present manifest is served without
# re-checking upstream, so a tag mutated upstream is only picked up after the interval elapses.
@test "sync image ondemand honors manifestCheckInterval" {
    zot_port3=`cat ${BATS_FILE_TMPDIR}/zot.port3`
    zot_port4=`cat ${BATS_FILE_TMPDIR}/zot.port4`

    # push image A (golang) upstream under a dedicated repo:tag
    run skopeo --insecure-policy copy --dest-tls-verify=false \
        oci:${TEST_DATA_DIR}/golang:1.20 \
        docker://127.0.0.1:${zot_port3}/interval-test:latest
    [ "$status" -eq 0 ]

    digest_a=$(manifest_digest http://127.0.0.1:${zot_port3}/v2/interval-test/manifests/latest)
    [ -n "${digest_a}" ]

    # first on-demand pull contacts upstream and caches image A
    downstream_digest=$(manifest_digest http://127.0.0.1:${zot_port4}/v2/interval-test/manifests/latest)
    [ "${downstream_digest}" = "${digest_a}" ]

    # mutate upstream: overwrite the SAME tag with a different image B (busybox)
    run skopeo --insecure-policy copy --dest-tls-verify=false \
        oci:${TEST_DATA_DIR}/busybox:1.36 \
        docker://127.0.0.1:${zot_port3}/interval-test:latest
    [ "$status" -eq 0 ]

    digest_b=$(manifest_digest http://127.0.0.1:${zot_port3}/v2/interval-test/manifests/latest)
    [ -n "${digest_b}" ]
    [ "${digest_b}" != "${digest_a}" ]

    # within the interval the downstream must keep serving cached image A (no upstream re-check)
    downstream_digest=$(manifest_digest http://127.0.0.1:${zot_port4}/v2/interval-test/manifests/latest)
    [ "${downstream_digest}" = "${digest_a}" ]

    # wait for manifestCheckInterval (30s) to elapse
    run sleep 40s

    # after the interval the downstream re-checks upstream and serves the updated image B
    downstream_digest=$(manifest_digest http://127.0.0.1:${zot_port4}/v2/interval-test/manifests/latest)
    [ "${downstream_digest}" = "${digest_b}" ]
}

# sync index
@test "sync image index periodically" {
    zot_port1=`cat ${BATS_FILE_TMPDIR}/zot.port1`
    zot_port3=`cat ${BATS_FILE_TMPDIR}/zot.port3`
    # --multi-arch below pushes an image index (containing many images) instead
    # of an image manifest (single image)
    run skopeo --insecure-policy copy --format=oci --dest-tls-verify=false --multi-arch=all \
        docker://ghcr.io/project-zot/test-images/busybox:1.38 \
        docker://127.0.0.1:${zot_port3}/busybox:latest
    [ "$status" -eq 0 ]
    run curl http://127.0.0.1:${zot_port3}/v2/_catalog
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.repositories | map(select(. == "busybox")) | .[]') = '"busybox"' ]
    run curl http://127.0.0.1:${zot_port3}/v2/busybox/tags/list
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.tags[]') = '"latest"' ]

    run sleep 30s

    run curl http://127.0.0.1:${zot_port1}/v2/_catalog
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.repositories | map(select(. == "busybox")) | .[]') = '"busybox"' ]

    run curl http://127.0.0.1:${zot_port1}/v2/busybox/tags/list
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.tags[]') = '"latest"' ]
}

@test "sync image index on demand" {
    zot_port2=`cat ${BATS_FILE_TMPDIR}/zot.port2`
    zot_port3=`cat ${BATS_FILE_TMPDIR}/zot.port3`
    # --multi-arch below pushes an image index (containing many images) instead
    # of an image manifest (single image)
    run skopeo --insecure-policy copy --format=oci --dest-tls-verify=false --multi-arch=all \
        docker://ghcr.io/project-zot/test-images/busybox:1.38 \
        docker://127.0.0.1:${zot_port3}/busybox:latest
    [ "$status" -eq 0 ]
    run curl http://127.0.0.1:${zot_port3}/v2/_catalog
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.repositories | map(select(. == "golang")) | .[]') = '"golang"' ]
    run curl http://127.0.0.1:${zot_port3}/v2/busybox/tags/list
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.tags[]') = '"latest"' ]

    # sync busybox index on demand
    run curl http://127.0.0.1:${zot_port2}/v2/busybox/manifests/latest
    [ "$status" -eq 0 ]

    run curl http://127.0.0.1:${zot_port2}/v2/_catalog
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.repositories | map(select(. == "golang")) | .[]') = '"golang"' ]

    run curl http://127.0.0.1:${zot_port2}/v2/busybox/tags/list
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.tags[]') = '"latest"' ]
}

# returns Docker-Content-Digest for an OCI index (or manifest) reference
function index_digest() {
    local url=$1
    curl -s -D - -o /dev/null \
        -H "Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json" \
        "${url}" | grep -i "docker-content-digest" | tr -d '\r' | awk '{print $2}'
}

# periodic platforms allowlist: full upstream index digest preserved; only linux/amd64 child materialized
@test "sync image index platforms filter periodically" {
    zot_port3=`cat ${BATS_FILE_TMPDIR}/zot.port3`
    zot_port5=`cat ${BATS_FILE_TMPDIR}/zot.port5`

    run skopeo --insecure-policy copy --format=oci --dest-tls-verify=false --multi-arch=all \
        docker://ghcr.io/project-zot/test-images/busybox:1.38 \
        docker://127.0.0.1:${zot_port3}/busybox-filtered:latest
    [ "$status" -eq 0 ]

    upstream_index=$(curl -s \
        -H "Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json" \
        http://127.0.0.1:${zot_port3}/v2/busybox-filtered/manifests/latest)
    [ -n "${upstream_index}" ]

    amd64_digest=$(echo "${upstream_index}" | jq -r '
        .manifests[]
        | select(.platform.os=="linux" and .platform.architecture=="amd64"
                 and ((.platform.variant // "") == "" or .platform.variant == "v1"))
        | .digest' | head -n1)
    arm64_digest=$(echo "${upstream_index}" | jq -r '
        .manifests[]
        | select(.platform.os=="linux" and .platform.architecture=="arm64")
        | .digest' | head -n1)
    [ -n "${amd64_digest}" ]
    [ -n "${arm64_digest}" ]
    [ "${amd64_digest}" != "${arm64_digest}" ]

    upstream_digest=$(index_digest http://127.0.0.1:${zot_port3}/v2/busybox-filtered/manifests/latest)
    [ -n "${upstream_digest}" ]

    # wait until periodic sync has copied the tag (PollInterval 10s)
    run sleep 30s

    run curl http://127.0.0.1:${zot_port5}/v2/busybox-filtered/tags/list
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.tags[]') = '"latest"' ]

    downstream_digest=$(index_digest http://127.0.0.1:${zot_port5}/v2/busybox-filtered/manifests/latest)
    [ "${downstream_digest}" = "${upstream_digest}" ]

    run curl -s -o /dev/null -w "%{http_code}" \
        -H "Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json" \
        http://127.0.0.1:${zot_port5}/v2/busybox-filtered/manifests/${amd64_digest}
    [ "$status" -eq 0 ]
    [ "$output" = "200" ]

    # onDemand is false, so a missing allowlisted-out arch stays 404
    run curl -s -o /dev/null -w "%{http_code}" \
        -H "Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json" \
        http://127.0.0.1:${zot_port5}/v2/busybox-filtered/manifests/${arm64_digest}
    [ "$status" -eq 0 ]
    [ "$output" = "404" ]
}

# sign signatures
@test "sign/verify with cosign" {
    zot_port3=`cat ${BATS_FILE_TMPDIR}/zot.port3`
    run cosign initialize
    [ "$status" -eq 0 ]
    run cosign generate-key-pair --output-key-prefix "${BATS_FILE_TMPDIR}/cosign-sign-sync-test"
    [ "$status" -eq 0 ]
    run cosign sign --key ${BATS_FILE_TMPDIR}/cosign-sign-sync-test.key localhost:${zot_port3}/golang:1.20 --yes
    [ "$status" -eq 0 ]
    run env COSIGN_EXPERIMENTAL=1 cosign sign --new-bundle-format=true --registry-referrers-mode=oci-1-1 --key ${BATS_FILE_TMPDIR}/cosign-sign-sync-test.key localhost:${zot_port3}/golang:1.20 --yes
    [ "$status" -eq 0 ]
    run cosign verify --key ${BATS_FILE_TMPDIR}/cosign-sign-sync-test.pub localhost:${zot_port3}/golang:1.20
    [ "$status" -eq 0 ]
}

@test "sign/verify with notation" {
    zot_port3=`cat ${BATS_FILE_TMPDIR}/zot.port3`
    run notation cert generate-test "notation-sign-sync-test"
    [ "$status" -eq 0 ]

    local trust_policy_file=/tmp/trustpolicy.json

    cat <<EOF >"${trust_policy_file}"
{
    "version": "1.0",
    "trustPolicies": [
        {
            "name": "notation-sign-sync-test",
            "registryScopes": [ "*" ],
            "signatureVerification": {
                "level" : "strict"
            },
            "trustStores": [ "ca:notation-sign-sync-test" ],
            "trustedIdentities": [
                "*"
            ]
        }
    ]
}
EOF
    run notation policy import --force "${trust_policy_file}"
    [ "$status" -eq 0 ]
    run notation sign --debug --verbose --key "notation-sign-sync-test" --insecure-registry localhost:${zot_port3}/golang:1.20
    [ "$status" -eq 0 ]
    run notation verify --debug --verbose --insecure-registry localhost:${zot_port3}/golang:1.20
    [ "$status" -eq 0 ]
    run notation list --insecure-registry localhost:${zot_port3}/golang:1.20
    [ "$status" -eq 0 ]
}

@test "sync signatures periodically" {
    zot_port1=`cat ${BATS_FILE_TMPDIR}/zot.port1`
    # wait for signatures to be copied (PollInterval is 10s; allow extra margin on slow CI)
    run sleep 15s

    retry_until_success 12 5 notation verify --insecure-registry localhost:${zot_port1}/golang:1.20
    retry_until_success 12 5 cosign verify --key ${BATS_FILE_TMPDIR}/cosign-sign-sync-test.pub localhost:${zot_port1}/golang:1.20
}

@test "sync signatures ondemand" {
    zot_port2=`cat ${BATS_FILE_TMPDIR}/zot.port2`
    run notation verify --insecure-registry localhost:${zot_port2}/golang:1.20
    [ "$status" -eq 0 ]

    run cosign verify --key ${BATS_FILE_TMPDIR}/cosign-sign-sync-test.pub localhost:${zot_port2}/golang:1.20
    [ "$status" -eq 0 ]
}

# sync oras artifacts
@test "push oras artifact periodically" {
    zot_port3=`cat ${BATS_FILE_TMPDIR}/zot.port3`
    local src=${BATS_FILE_TMPDIR}/oras-push
    mkdir -p "${src}"
    echo "{\"name\":\"foo\",\"value\":\"bar\"}" > "${src}/config.json"
    echo "hello world" > "${src}/artifact.txt"
    # oras rejects absolute paths and stores the given name as the layer title.
    pushd "${src}" >/dev/null
    run oras push --plain-http 127.0.0.1:${zot_port3}/hello-artifact:v2 \
        --config config.json:application/vnd.acme.rocket.config.v1+json \
        artifact.txt:text/plain -d -v
    popd >/dev/null
    [ "$status" -eq 0 ]
}

@test "sync oras artifact periodically" {
    zot_port1=`cat ${BATS_FILE_TMPDIR}/zot.port1`
    local out=${BATS_FILE_TMPDIR}/oras-pull
    mkdir -p "${out}"
    # wait for oras artifact to be copied
    run sleep 15s
    run oras pull --plain-http --output "${out}" 127.0.0.1:${zot_port1}/hello-artifact:v2 -d -v
    [ "$status" -eq 0 ]
    grep -q "hello world" "${out}/artifact.txt"
}

@test "sync oras artifact on demand" {
    zot_port2=`cat ${BATS_FILE_TMPDIR}/zot.port2`
    local out=${BATS_FILE_TMPDIR}/oras-pull-ondemand
    mkdir -p "${out}"
    run oras pull --plain-http --output "${out}" 127.0.0.1:${zot_port2}/hello-artifact:v2 -d -v
    [ "$status" -eq 0 ]
    grep -q "hello world" "${out}/artifact.txt"
}

# sync helm chart
@test "push helm chart" {
    zot_port3=`cat ${BATS_FILE_TMPDIR}/zot.port3`
    run helm package ${BATS_FILE_TMPDIR}/helm-charts/charts/zot -d ${BATS_FILE_TMPDIR}
    [ "$status" -eq 0 ]
    local chart_version=$(awk '/version/{printf $2}' ${BATS_FILE_TMPDIR}/helm-charts/charts/zot/Chart.yaml)
    run helm push ${BATS_FILE_TMPDIR}/zot-${chart_version}.tgz oci://localhost:${zot_port3}/zot-chart
    [ "$status" -eq 0 ]
}

@test "sync helm chart periodically" {
    zot_port1=`cat ${BATS_FILE_TMPDIR}/zot.port1`
     # wait for helm chart to be copied
    run sleep 15s

    local chart_version=$(awk '/version/{printf $2}' ${BATS_FILE_TMPDIR}/helm-charts/charts/zot/Chart.yaml)
    run helm pull oci://localhost:${zot_port1}/zot-chart/zot --version ${chart_version} -d ${BATS_FILE_TMPDIR}
    [ "$status" -eq 0 ]
}

@test "sync helm chart on demand" {
    zot_port2=`cat ${BATS_FILE_TMPDIR}/zot.port2`
    local chart_version=$(awk '/version/{printf $2}' ${BATS_FILE_TMPDIR}/helm-charts/charts/zot/Chart.yaml)
    run helm pull oci://localhost:${zot_port2}/zot-chart/zot --version ${chart_version} -d ${BATS_FILE_TMPDIR}
    [ "$status" -eq 0 ]
}

# sync OCI artifacts
@test "push OCI artifact (oci image mediatype) with regclient" {
    zot_port1=`cat ${BATS_FILE_TMPDIR}/zot.port1`
    zot_port2=`cat ${BATS_FILE_TMPDIR}/zot.port2`
    zot_port3=`cat ${BATS_FILE_TMPDIR}/zot.port3`
    run regctl registry set localhost:${zot_port3} --tls disabled
    run regctl registry set localhost:${zot_port1} --tls disabled
    run regctl registry set localhost:${zot_port2} --tls disabled

    run regctl artifact put localhost:${zot_port3}/artifact:demo <<EOF
this is an oci image artifact
EOF
    [ "$status" -eq 0 ]
}

@test "sync OCI artifact (oci image mediatype) periodically" {
    zot_port1=`cat ${BATS_FILE_TMPDIR}/zot.port1`
    # wait for helm chart to be copied
    run sleep 15s
    run regctl manifest get localhost:${zot_port1}/artifact:demo
    [ "$status" -eq 0 ]
    run regctl artifact get localhost:${zot_port1}/artifact:demo
    [ "$status" -eq 0 ]
    [ "${lines[-1]}" == "this is an oci image artifact" ]
}

@test "sync OCI artifact (oci image mediatype) on demand" {
    zot_port2=`cat ${BATS_FILE_TMPDIR}/zot.port2`
    run regctl manifest get localhost:${zot_port2}/artifact:demo
    [ "$status" -eq 0 ]
    run regctl artifact get localhost:${zot_port2}/artifact:demo
    [ "$status" -eq 0 ]
    [ "${lines[-1]}" == "this is an oci image artifact" ]
}

@test "push OCI artifact (oci artifact mediatype) with regclient" {
    zot_port3=`cat ${BATS_FILE_TMPDIR}/zot.port3`
    run regctl artifact put --artifact-type "application/vnd.example.icecream.v1"  localhost:${zot_port3}/newartifact:demo <<EOF
this is an oci artifact
EOF
    [ "$status" -eq 0 ]
}

@test "sync OCI artifact (oci artifact mediatype) periodically" {
    zot_port1=`cat ${BATS_FILE_TMPDIR}/zot.port1`
    # wait for helm chart to be copied
    run sleep 15s
    run regctl manifest get localhost:${zot_port1}/newartifact:demo
    [ "$status" -eq 0 ]
    run regctl artifact get localhost:${zot_port1}/newartifact:demo
    [ "$status" -eq 0 ]
    [ "${lines[-1]}" == "this is an oci artifact" ]
}

@test "sync OCI artifact (oci artifact mediatype) on demand" {
    zot_port2=`cat ${BATS_FILE_TMPDIR}/zot.port2`
    run regctl manifest get localhost:${zot_port2}/newartifact:demo
    [ "$status" -eq 0 ]
    run regctl artifact get localhost:${zot_port2}/newartifact:demo
    [ "$status" -eq 0 ]
    [ "${lines[-1]}" == "this is an oci artifact" ]
}

@test "push OCI artifact references with regclient" {
    zot_port3=`cat ${BATS_FILE_TMPDIR}/zot.port3`
    run regctl artifact put localhost:${zot_port3}/manifest-ref:demo <<EOF
test artifact
EOF
    [ "$status" -eq 0 ]
    run regctl artifact list localhost:${zot_port3}/manifest-ref:demo --format raw-body
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.manifests | length') -eq 0 ]
    run regctl artifact put --annotation  demo=true --annotation format=oci --artifact-type "application/vnd.example.icecream.v1" --subject localhost:${zot_port3}/manifest-ref:demo << EOF
test reference
EOF
    [ "$status" -eq 0 ]
    # with artifact media-type
    run regctl artifact put localhost:${zot_port3}/artifact-ref:demo <<EOF
test artifact
EOF
    [ "$status" -eq 0 ]
    run regctl artifact list localhost:${zot_port3}/artifact-ref:demo --format raw-body
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.manifests | length') -eq 0 ]
    run regctl artifact put --annotation  demo=true --annotation format=oci --artifact-type "application/vnd.example.icecream.v1" --subject localhost:${zot_port3}/artifact-ref:demo << EOF
test reference
EOF
    [ "$status" -eq 0 ]
}

@test "sync OCI artifact references periodically" {
    zot_port1=`cat ${BATS_FILE_TMPDIR}/zot.port1`
    # wait for OCI artifacts to be copied
    run sleep 20s
    run regctl artifact get localhost:${zot_port1}/manifest-ref:demo
    [ "$status" -eq 0 ]
    [ "${lines[-1]}" == "test artifact" ]
    run regctl artifact list localhost:${zot_port1}/manifest-ref:demo --format raw-body
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.manifests | length') -eq 1 ]
    run regctl artifact list --filter-artifact-type "application/vnd.example.icecream.v1" localhost:${zot_port1}/manifest-ref:demo --format raw-body
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.manifests | length') -eq 1 ]
    run regctl artifact list --filter-artifact-type "application/invalid" localhost:${zot_port1}/manifest-ref:demo --format raw-body
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.manifests | length') -eq 0 ]
    # with artifact media-type
    run regctl artifact get localhost:${zot_port1}/artifact-ref:demo
    [ "$status" -eq 0 ]
    [ "${lines[-1]}" == "test artifact" ]
    run regctl artifact list localhost:${zot_port1}/artifact-ref:demo --format raw-body
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.manifests | length') -eq 1 ]
    run regctl artifact list --filter-artifact-type "application/vnd.example.icecream.v1" localhost:${zot_port1}/artifact-ref:demo --format raw-body
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.manifests | length') -eq 1 ]
    run regctl artifact list --filter-artifact-type "application/invalid" localhost:${zot_port1}/artifact-ref:demo --format raw-body
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.manifests | length') -eq 0 ]
}

@test "sync OCI artifact references on demand" {
    zot_port2=`cat ${BATS_FILE_TMPDIR}/zot.port2`
    run regctl artifact get localhost:${zot_port2}/manifest-ref:demo
    [ "$status" -eq 0 ]
    [ "${lines[-1]}" == "test artifact" ]
    run regctl artifact list localhost:${zot_port2}/manifest-ref:demo --format raw-body
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.manifests | length') -eq 1 ]
    run regctl artifact list --filter-artifact-type "application/vnd.example.icecream.v1" localhost:${zot_port2}/manifest-ref:demo --format raw-body
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.manifests | length') -eq 1 ]
    run regctl artifact list --filter-artifact-type "application/invalid" localhost:${zot_port2}/manifest-ref:demo --format raw-body
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.manifests | length') -eq 0 ]
    # with artifact media-type
    run regctl artifact get localhost:${zot_port2}/artifact-ref:demo
    [ "$status" -eq 0 ]
    [ "${lines[-1]}" == "test artifact" ]
    run regctl artifact list localhost:${zot_port2}/artifact-ref:demo --format raw-body
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.manifests | length') -eq 1 ]
    run regctl artifact list --filter-artifact-type "application/vnd.example.icecream.v1" localhost:${zot_port2}/artifact-ref:demo --format raw-body
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.manifests | length') -eq 1 ]
    run regctl artifact list --filter-artifact-type "application/invalid" localhost:${zot_port2}/artifact-ref:demo --format raw-body
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.manifests | length') -eq 0 ]
}

# A repository that no sync registry covers is served from local storage: the
# on-demand attempt for it is not a failure and must not be logged as one.
@test "requests for a repository excluded from sync log no sync error" {
    zot_port2=`cat ${BATS_FILE_TMPDIR}/zot.port2`
    local zot_log=${BATS_FILE_TMPDIR}/zot-ondemand.log

    # local/golang matches the exclude pattern of the on-demand instance
    run skopeo --insecure-policy copy --dest-tls-verify=false \
        oci:${TEST_DATA_DIR}/golang:1.20 \
        docker://127.0.0.1:${zot_port2}/local/golang:1.20
    [ "$status" -eq 0 ]

    # a manifest request by tag is answered from local storage
    local digest=$(manifest_digest http://127.0.0.1:${zot_port2}/v2/local/golang/manifests/1.20)
    [ -n "${digest}" ]

    run curl -s -o /dev/null -w "%{http_code}" \
        http://127.0.0.1:${zot_port2}/v2/local/golang/referrers/${digest}
    [ "$status" -eq 0 ]
    [ "$output" = "200" ]

    # each route reports the skipped sync for this repository, and not as an error
    run jq -Rnr '[
        inputs
        | fromjson?
        | objects
        | select(.repository == "local/golang" and (.message | startswith("failed to sync image")))
    ] | [
        (map(select(.message == "failed to sync image")) | length),
        (map(select(.message == "failed to sync image referrers")) | length),
        (map(select(.level == "error")) | length)
    ] | @tsv' "${zot_log}"
    [ "$status" -eq 0 ]
    local manifest_lines=$(echo "${output}" | cut -f1)
    local referrers_lines=$(echo "${output}" | cut -f2)
    local error_lines=$(echo "${output}" | cut -f3)
    [ "${manifest_lines}" -ge 1 ]
    [ "${referrers_lines}" -ge 1 ]
    [ "${error_lines}" -eq 0 ]

    # the sync service says that its rules leave the repository out at debug level only
    run jq -Rnr '[
        inputs
        | fromjson?
        | objects
        | select((.repo // .repository) == "local/golang" and (.message | startswith("will not sync")))
    ] | [
        (map(select(.message | startswith("will not sync image"))) | length),
        (map(select(.message | startswith("will not sync reference"))) | length),
        (map(select(.level != "debug")) | length)
    ] | @tsv' "${zot_log}"
    [ "$status" -eq 0 ]
    local filtered_manifest_lines=$(echo "${output}" | cut -f1)
    local filtered_referrers_lines=$(echo "${output}" | cut -f2)
    local filtered_above_debug=$(echo "${output}" | cut -f3)
    [ "${filtered_manifest_lines}" -ge 1 ]
    [ "${filtered_referrers_lines}" -ge 1 ]
    [ "${filtered_above_debug}" -eq 0 ]
}
