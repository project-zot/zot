# Note: Intended to be run as "make run-blackbox-tests" or "make run-blackbox-ci"
#       Makefile target installs & checks all necessary tooling
#       Extra tools that are not covered in Makefile target needs to be added in verify_prerequisites()

load helpers_zot
load ../port_helper

# Minimal valid OCI manifest used to probe the quota middleware directly via curl.
# The quota middleware rejects manifest PUTs for new repos before content validation,
# so the config blob referenced here does not need to exist in the registry.
MINIMAL_MANIFEST='{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:44136fa355ba77b9ad7b468a8c5e4f9b85d40e49c15ebd6a4e40ac9eb25c6a80","size":2},"layers":[]}'

function verify_prerequisites {
    if [ ! $(command -v curl) ]; then
        echo "you need to install curl as a prerequisite to running the tests" >&3
        return 1
    fi

    if [ ! $(command -v jq) ]; then
        echo "you need to install jq as a prerequisite to running the tests" >&3
        return 1
    fi

    return 0
}

function setup_file() {
    # Verify prerequisites are available
    if ! verify_prerequisites; then
        exit 1
    fi

    # Download test data to folder common for the entire suite, not just this file
    skopeo --insecure-policy copy --format=oci docker://ghcr.io/project-zot/golang:1.20 oci:${TEST_DATA_DIR}/golang:1.20
    skopeo --insecure-policy copy --format=oci docker://ghcr.io/project-zot/test-images/alpine:3.17.3 oci:${TEST_DATA_DIR}/alpine:3.17.3

    local golang_blob_bytes
    golang_blob_bytes=$(find ${TEST_DATA_DIR}/golang/blobs/sha256 -type f -printf '%s\n' | awk '{sum += $1} END {print sum}')
    local max_repo_bytes=$((golang_blob_bytes + 4096))

    # Setup zot server with maxRepos=2 and a byte quota just above the first real image.
    local zot_root_dir=${BATS_FILE_TMPDIR}/zot
    local zot_config_file=${BATS_FILE_TMPDIR}/zot_config.json
    mkdir -p ${zot_root_dir}
    zot_port=$(get_free_port_for_service "zot")
    echo ${zot_port} > ${BATS_FILE_TMPDIR}/zot.port
    cat > ${zot_config_file}<<EOF
{
    "distSpecVersion": "1.1.1",
    "storage": {
        "rootDirectory": "${zot_root_dir}",
        "maxRepos": 2,
        "maxRepoBytes": ${max_repo_bytes}
    },
    "http": {
        "address": "0.0.0.0",
        "port": "${zot_port}"
    },
    "log": {
        "level": "debug",
        "output": "${BATS_FILE_TMPDIR}/zot.log"
    }
}
EOF
    zot_serve ${ZOT_PATH} ${zot_config_file}
    wait_zot_reachable ${zot_port}
}

function teardown() {
    # conditionally printing on failure is possible from teardown but not from teardown_file
    cat ${BATS_FILE_TMPDIR}/zot.log
}

function teardown_file() {
    zot_stop_all
}

@test "push first image to repo1 succeeds" {
    zot_port=`cat ${BATS_FILE_TMPDIR}/zot.port`
    run skopeo --insecure-policy copy --dest-tls-verify=false \
        oci:${TEST_DATA_DIR}/golang:1.20 \
        docker://127.0.0.1:${zot_port}/repo1:v1
    [ "$status" -eq 0 ]
    run curl http://127.0.0.1:${zot_port}/v2/_catalog
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.repositories | length') -eq 1 ]
}

@test "push second image to repo2 succeeds" {
    zot_port=`cat ${BATS_FILE_TMPDIR}/zot.port`
    run skopeo --insecure-policy copy --dest-tls-verify=false \
        oci:${TEST_DATA_DIR}/golang:1.20 \
        docker://127.0.0.1:${zot_port}/repo2:v1
    [ "$status" -eq 0 ]
    run curl http://127.0.0.1:${zot_port}/v2/_catalog
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.repositories | length') -eq 2 ]
}

@test "real image growth exceeding maxRepoBytes returns HTTP 413" {
    zot_port=`cat ${BATS_FILE_TMPDIR}/zot.port`
    run skopeo --insecure-policy copy --dest-tls-verify=false \
        oci:${TEST_DATA_DIR}/alpine:3.17.3 \
        docker://127.0.0.1:${zot_port}/repo1:alpine
    [ "$status" -ne 0 ]

    # The image's layer does not fit: its upload is refused by the blob quota, whichever way it
    # is sent (skopeo finishes with an empty PUT after PATCH; this is a monolithic POST).
    layer=$(ls -S ${TEST_DATA_DIR}/alpine/blobs/sha256 | head -1)
    run curl -s -o /dev/null -w "%{http_code}" \
        -X POST \
        -H "Content-Type: application/octet-stream" \
        --data-binary "@${TEST_DATA_DIR}/alpine/blobs/sha256/${layer}" \
        "http://127.0.0.1:${zot_port}/v2/repo1/blobs/uploads/?digest=sha256:${layer}"
    [ "$status" -eq 0 ]
    [ "${lines[-1]}" -eq 413 ]

    # So the manifest is refused too, as referencing a blob the repository does not have.
    manifest=$(skopeo inspect --raw oci:${TEST_DATA_DIR}/alpine:3.17.3)
    run curl -s -w "\n%{http_code}" \
        -X PUT \
        -H "Content-Type: application/vnd.oci.image.manifest.v1+json" \
        -d "${manifest}" \
        "http://127.0.0.1:${zot_port}/v2/repo1/manifests/alpine"
    [ "$status" -eq 0 ]
    [ "${lines[-1]}" -eq 400 ]
    [[ "${output}" == *MANIFEST_BLOB_UNKNOWN* ]]
}

@test "push manifest to new repo3 returns HTTP 413 when quota is reached" {
    zot_port=`cat ${BATS_FILE_TMPDIR}/zot.port`
    # Push a minimal OCI manifest; the quota middleware rejects it before content validation
    run curl -s -o /dev/null -w "%{http_code}" \
        -X PUT \
        -H "Content-Type: application/vnd.oci.image.manifest.v1+json" \
        -d "${MINIMAL_MANIFEST}" \
        "http://127.0.0.1:${zot_port}/v2/repo3/manifests/v1"
    [ "$status" -eq 0 ]
    [ "${lines[-1]}" -eq 413 ]
}

@test "413 response body contains DENIED code and limit detail" {
    zot_port=`cat ${BATS_FILE_TMPDIR}/zot.port`
    run curl -s \
        -X PUT \
        -H "Content-Type: application/vnd.oci.image.manifest.v1+json" \
        -d "${MINIMAL_MANIFEST}" \
        "http://127.0.0.1:${zot_port}/v2/repo3/manifests/v1"
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq -r '.errors[0].code') = "DENIED" ]
    [ $(echo "${lines[-1]}" | jq -r '.errors[0].detail.limit') = "2" ]
}

@test "push new tag to existing repo1 at limit succeeds" {
    zot_port=`cat ${BATS_FILE_TMPDIR}/zot.port`
    run skopeo --insecure-policy copy --dest-tls-verify=false \
        oci:${TEST_DATA_DIR}/golang:1.20 \
        docker://127.0.0.1:${zot_port}/repo1:v2
    [ "$status" -eq 0 ]
}

@test "deleting a repo at the limit frees a slot for a new repo" {
    zot_port=`cat ${BATS_FILE_TMPDIR}/zot.port`

    # repo2 holds one tag; remove its manifest so the repo is empty.
    digest=$(curl -s -o /dev/null -D - \
        -H "Accept: application/vnd.oci.image.manifest.v1+json" \
        "http://127.0.0.1:${zot_port}/v2/repo2/manifests/v1" \
        | tr -d '\r' | grep -i '^docker-content-digest:' | awk '{print $2}')
    [ -n "$digest" ]

    run curl -s -o /dev/null -w "%{http_code}" -X DELETE \
        "http://127.0.0.1:${zot_port}/v2/repo2/manifests/${digest}"
    [ "$status" -eq 0 ]
    [ "${lines[-1]}" -eq 202 ]

    # The layout goes with the quota slot, so the catalog must not list repo2 anymore.
    run curl -s http://127.0.0.1:${zot_port}/v2/_catalog
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq 'any(.repositories[]; . == "repo2") | not') = "true" ]

    # The freed slot lets a differently named repo be created.
    run skopeo --insecure-policy copy --dest-tls-verify=false \
        oci:${TEST_DATA_DIR}/golang:1.20 \
        docker://127.0.0.1:${zot_port}/repo4:v1
    [ "$status" -eq 0 ]

    run curl -s http://127.0.0.1:${zot_port}/v2/_catalog
    [ "$status" -eq 0 ]
    [ $(echo "${lines[-1]}" | jq '.repositories | sort | join(",")') = '"repo1,repo4"' ]
}

# Guards the opposite direction to the test above: releasing a slot must not
# release more than one, so the quota still applies once the freed slot is taken.
@test "quota still applies after the freed slot is taken" {
    zot_port=`cat ${BATS_FILE_TMPDIR}/zot.port`
    run curl -s -o /dev/null -w "%{http_code}" \
        -X PUT \
        -H "Content-Type: application/vnd.oci.image.manifest.v1+json" \
        -d "${MINIMAL_MANIFEST}" \
        "http://127.0.0.1:${zot_port}/v2/repo5/manifests/v1"
    [ "$status" -eq 0 ]
    [ "${lines[-1]}" -eq 413 ]
}
