# Note: Intended to be run as "make run-blackbox-tests" or "make run-blackbox-ci"
#       Makefile target installs & checks all necessary tooling
#       Extra tools that are not covered in Makefile target needs to be added in verify_prerequisites()

load helpers_zot
load helpers_pushpull
load ../port_helper

function setup_file() {
    # Use unique config name based on test file name and test run to avoid conflicts
    export REGISTRY_NAME=$(basename "${BASH_SOURCE[0]}" .bats)-$(basename "${BATS_FILE_TMPDIR}")
    # Verify prerequisites are available
    if ! verify_prerequisites; then
        exit 1
    fi
    pushpull_isolate_regctl_config
    # Download test data to folder common for the entire suite, not just this file
    skopeo --insecure-policy copy --format=oci docker://ghcr.io/project-zot/golang:1.20 oci:${TEST_DATA_DIR}/golang:1.20
    # Setup zot server
    local zot_root_dir=${BATS_FILE_TMPDIR}/zot
    local zot_config_file=${BATS_FILE_TMPDIR}/zot_config.json
    local oci_data_dir=${BATS_FILE_TMPDIR}/oci
    mkdir -p ${zot_root_dir}
    mkdir -p ${oci_data_dir}
    touch "${zot_root_dir}/zot-log.json"
    zot_port=$(get_free_port_for_service "zot")
    echo ${zot_port} > ${BATS_FILE_TMPDIR}/zot.port
    cat > ${zot_config_file}<<JSON
{
    "distSpecVersion": "1.1.1",
    "storage": {
        "rootDirectory": "${zot_root_dir}"
    },
    "http": {
        "address": "0.0.0.0",
        "port": "${zot_port}"
    },
    "log": {
        "level": "debug",
        "output": "${zot_root_dir}/zot-log.json"
    },
    "extensions": {
        "search": {
            "cve": {
                "updateInterval": "2h"
            }
        },
        "ui": {
            "enable": true
        }
    }
}
JSON
    git -C ${BATS_FILE_TMPDIR} clone https://github.com/project-zot/helm-charts.git
    zot_rel_serve ${zot_config_file}
    wait_zot_reachable ${zot_port}

    # setup zli to add zot registry to configs
    local registry_url="http://127.0.0.1:${zot_port}/"
    zli_add_config ${REGISTRY_NAME} ${registry_url}
}

function teardown() {
    # conditionally printing on failure is possible from teardown but not from teardown_file
    [ -f "${BATS_FILE_TMPDIR}/zot/zot-log.json" ] && cat "${BATS_FILE_TMPDIR}/zot/zot-log.json"
}

function teardown_file() {
    zot_stop_all
}

# ==============================================================================
# RELEASE TESTS - Test released version before upgrade
# ==============================================================================

@test "[release] push image" {
    helper_push_image golang 1.20 oci:${TEST_DATA_DIR}/golang:1.20
}

@test "[release] push duplicate images for migration test" {
    # Pushing the same content to multiple repos exercises the release binary's old
    # per-repo dedupe mechanism (no _blobstore yet) - this is what the upgrade to the
    # new binary's global blobstore has to consolidate, not just an empty-store no-op.
    local zot_port=$(get_zot_port)
    local digests_file=${BATS_FILE_TMPDIR}/migration-digests.txt

    # create the file, or empty it if it already exists
    : > ${digests_file}

    for repo in migration-dup1 migration-dup2; do
        helper_push_image ${repo} 1.20 oci:${TEST_DATA_DIR}/golang:1.20
        local digest=$(skopeo inspect --tls-verify=false docker://127.0.0.1:${zot_port}/${repo}:1.20 | jq -r '.Digest')
        [ -n "${digest}" ]
        echo "${repo}=${digest}" >> ${digests_file}
    done
}

@test "[release] pull image" {
    helper_pull_image golang 1.20
}

@test "[release] push image index" {
    helper_push_image_index docker://ghcr.io/project-zot/test-images/busybox:1.38 busybox latest
}

@test "[release] pull image index" {
    helper_pull_image_index busybox latest
}

@test "[release] push oras artifact" {
    helper_push_oras_artifact hello-artifact v2
}

@test "[release] pull oras artifact" {
    helper_pull_oras_artifact hello-artifact v2
}

@test "[release] attach oras artifacts" {
    helper_attach_oras_artifacts golang 1.20
}

@test "[release] discover oras artifacts" {
    helper_discover_oras_artifacts golang 1.20 2
}

@test "[release] add and list tags using oras" {
    helper_add_and_list_tags_using_oras
}

@test "[release] push helm chart" {
    helper_push_helm_chart
}

@test "[release] pull helm chart" {
    helper_pull_helm_chart
}

@test "[release] push image with regclient" {
    helper_push_image_with_regclient "ocidir://${TEST_DATA_DIR}/golang:1.20" test-regclient
}

@test "[release] pull image with regclient" {
    helper_pull_image_with_regclient test-regclient "ocidir://${TEST_DATA_DIR}/golang:1.20"
}

@test "[release] list repositories with regclient" {
    helper_list_repositories_with_regclient_pagination 2 busybox golang test-regclient "-2:busybox" "-1:golang"
}

@test "[release] list image tags with regclient" {
    helper_list_image_tags_with_regclient test-regclient
}

@test "[release] push manifest with regclient" {
    helper_push_manifest_with_regclient test-regclient 1.0.0
}

@test "[release] pull manifest with regclient" {
    helper_pull_manifest_with_regclient test-regclient
}

@test "[release] pull manifest with docker client" {
    helper_pull_manifest_with_docker_client test-regclient
}

@test "[release] pull manifest with crictl" {
    helper_pull_manifest_with_crictl test-regclient
}

@test "[release] push OCI artifact with regclient" {
    helper_push_oci_artifact_with_regclient artifact:demo
}

@test "[release] pull OCI artifact with regclient" {
    helper_pull_oci_artifact_with_regclient artifact:demo "this is an artifact"
}

@test "[release] push OCI artifact references with regclient" {
    helper_push_oci_artifact_references_with_regclient 0
}

@test "[release] pull OCI artifact references with regclient" {
    helper_pull_oci_artifact_references_with_regclient 1
}

@test "[release] build docker image and verify docker push and pull fail" {
    helper_build_docker_image_push_and_pull
}

@test "[release] list by image name" {
    zot_port=$(get_zot_port)
    run ${ZLI_PATH} repo list --config ${REGISTRY_NAME}
    [ "$status" -eq 0 ]

    echo ${lines[@]}
}

@test "[release] cve by image name and tag" {
    zot_port=$(get_zot_port)
    run ${ZLI_PATH} cve list golang:1.20 --config ${REGISTRY_NAME}
    [ "$status" -eq 0 ]

    echo ${lines[@]}

    found=0
    for i in "${lines[@]}"
    do
        if [[ "$i" = *"CVE-2011-4915    LOW      fs/proc/base.c in the Linux kernel through 3..."* ]]; then
            found=1
        fi
    done
    [ "$found" -eq 1 ]
}

# ==============================================================================
# UPGRADE - Switch to new binary
# ==============================================================================

@test "[upgrade] upgrade to new binary" {
    zot_stop_all
    local zot_config_file=${BATS_FILE_TMPDIR}/zot_config.json
    local zot_port=$(get_zot_port)

    # A release with the global blobstore wrote the migration marker already, and the new binary
    # then has nothing to migrate; only a store from an earlier release is upgraded.
    local marker=${BATS_FILE_TMPDIR}/zot/_global_blobstore_migrated
    local migrated_by_release=false
    if [ -f "${marker}" ]; then
        migrated_by_release=true
    fi

    # The global-blobstore migration runs synchronously before the HTTP server starts listening.
    # This allows the reachability wait below to be used to measure the migration duration.
    local start=$(date +%s)
    zot_serve ${ZOT_PATH} ${zot_config_file}
    wait_zot_reachable ${zot_port}
    local end=$(date +%s)
    echo "migration + startup took $((end-start)) sec" >&3

    local zot_log_file=${BATS_FILE_TMPDIR}/zot/zot-log.json
    if [ "${migrated_by_release}" = false ]; then
        run grep -q "global blobstore upgrade completed" ${zot_log_file}
        [ "${status}" -eq 0 ]
    fi

    [ -f "${marker}" ]

    sleep 60    # zot does additional initialization/verification during startup
}

# ==============================================================================
# NEW TESTS - Test new version after upgrade
# After upgrading to the new binary, expect additional artifacts (a signature
# and an sbom) that were attached
# ==============================================================================

@test "[new] existing list by image name" {
    zot_port=$(get_zot_port)
    run ${ZLI_PATH} repo list --config ${REGISTRY_NAME}
    [ "$status" -eq 0 ]

    echo ${lines[@]}
    found=0
    for i in "${lines[@]}"
    do
        case "$i" in 
            busybox | golang)
                ((++found))
                ;;
            *)
                ;;
        esac
    done
    [ "$found" -eq 2 ]
}

@test "[new] existing cve by image name and tag" {
    zot_port=$(get_zot_port)
    run ${ZLI_PATH} cve list golang:1.20 --config ${REGISTRY_NAME}
    [ "$status" -eq 0 ]

    echo ${lines[@]}

    found=0
    for i in "${lines[@]}"
    do
        if [[ "$i" = *"CVE-2011-4915    LOW      fs/proc/base.c in the Linux kernel through 3..."* ]]; then
            found=1
        fi
    done
    [ "$found" -eq 1 ]
}

@test "[new] existing pull image" {
    helper_pull_image golang 1.20
}

@test "[new] migrated duplicate images pull back with unchanged digests" {
    local zot_port=$(get_zot_port)
    local digests_file=${BATS_FILE_TMPDIR}/migration-digests.txt

    # Fail loudly on a missing/empty file instead of the while loop silently no-op'ing.
    [ -s "${digests_file}" ]

    local checked=0
    local expected_count=$(wc -l < "${digests_file}")

    while IFS='=' read -r repo expected_digest; do
        helper_pull_image ${repo} 1.20
        local digest=$(skopeo inspect --tls-verify=false docker://127.0.0.1:${zot_port}/${repo}:1.20 | jq -r '.Digest')
        [ "${digest}" = "${expected_digest}" ]
        checked=$((checked + 1))
    done < "${digests_file}"

    [ "${checked}" -eq "${expected_count}" ]
}

@test "[new] existing pull image index" {
    helper_pull_image_index busybox latest
}

@test "[new] existing pull oras artifact" {
    helper_pull_oras_artifact hello-artifact v2
}

@test "[new] existing list repositories with regclient" {
    helper_list_repositories_with_regclient_pagination 4 busybox golang test-regclient "-2:busybox" "-1:golang"
}

@test "[new] push image" {
    helper_assert_catalog_has_repo golang
    helper_push_image golang 1.20 oci:${TEST_DATA_DIR}/golang:1.20
    helper_push_image alpine 3.17.3 docker://ghcr.io/project-zot/test-images/alpine:3.17.3
    helper_assert_catalog_has_repo golang
    helper_assert_catalog_has_repo alpine
    helper_assert_repo_has_tag golang 1.20
}

@test "[new] pull image" {
    helper_pull_image golang 1.20
}

@test "[new] push image index" {
    helper_push_image_index docker://ghcr.io/project-zot/test-images/busybox:1.38 busybox latest
}

@test "[new] pull image index" {
    helper_pull_image_index busybox latest
}

@test "[new] delete image index" {
    helper_delete_manifest busybox latest
}

@test "[new] push oras artifact" {
    helper_push_oras_artifact hello-artifact v2
}

@test "[new] pull oras artifact" {
    helper_pull_oras_artifact hello-artifact v2
}

@test "[new] attach oras artifacts" {
    helper_attach_oras_artifacts golang 1.20
}

@test "[new] discover oras artifacts" {
    helper_discover_oras_artifacts golang 1.20 4
}

@test "[new] add and list tags using oras" {
    helper_add_and_list_tags_using_oras
}

@test "[new] push helm chart" {
    helper_push_helm_chart
}

@test "[new] pull helm chart" {
    helper_pull_helm_chart
}

@test "[new] push image with regclient" {
    helper_push_image_with_regclient "ocidir://${TEST_DATA_DIR}/golang:1.20" test-regclient
}

@test "[new] pull image with regclient" {
    helper_pull_image_with_regclient test-regclient "ocidir://${TEST_DATA_DIR}/golang:1.20"
}

@test "[new] list repositories with regclient" {
    helper_list_repositories_with_regclient_pagination 4 busybox golang test-regclient "0:alpine" "-1:busybox"
}

@test "[new] list image tags with regclient" {
    helper_list_image_tags_with_regclient test-regclient
}

@test "[new] push manifest with regclient" {
    helper_push_manifest_with_regclient test-regclient 1.0.0
}

@test "[new] pull manifest with regclient" {
    helper_pull_manifest_with_regclient test-regclient
}

@test "[new] pull manifest with docker client" {
    helper_pull_manifest_with_docker_client test-regclient
}

@test "[new] pull manifest with crictl" {
    helper_pull_manifest_with_crictl test-regclient
}

@test "[new] push OCI artifact with regclient" {
    helper_push_oci_artifact_with_regclient artifact:demo
}

@test "[new] pull OCI artifact with regclient" {
    helper_pull_oci_artifact_with_regclient artifact:demo "this is an artifact"
}

@test "[new] push OCI artifact references with regclient" {
    helper_push_oci_artifact_references_with_regclient 1
}

@test "[new] pull OCI artifact references with regclient" {
    helper_pull_oci_artifact_references_with_regclient 1
}

@test "[new] build docker image and verify docker push and pull fail" {
    helper_build_docker_image_push_and_pull
}

@test "[new] list by image name" {
    zot_port=$(get_zot_port)
    run ${ZLI_PATH} repo list --config ${REGISTRY_NAME}
    [ "$status" -eq 0 ]

    echo ${lines[@]}
    found=0
    for i in "${lines[@]}"
    do
        case "$i" in 
            alpine | busybox | golang)
                ((++found))
                ;;
            *)
                ;;
        esac
    done
    [ "$found" -eq 3 ]
}

@test "[new] cve by image name and tag" {
    zot_port=$(get_zot_port)
    run ${ZLI_PATH} cve list golang:1.20 --config ${REGISTRY_NAME}
    [ "$status" -eq 0 ]

    echo ${lines[@]}

    found=0
    for i in "${lines[@]}"
    do
        if [[ "$i" = *"CVE-2011-4915    LOW      fs/proc/base.c in the Linux kernel through 3..."* ]]; then
            found=1
        fi
    done
    [ "$found" -eq 1 ]

    run ${ZLI_PATH} cve list alpine:3.17.3 --config ${REGISTRY_NAME}
    [ "$status" -eq 0 ]

    echo ${lines[@]}

    found=0
    for i in "${lines[@]}"
    do
        # Severity can change with Trivy DB / vulnSeveritySources (e.g. auto); match CVE id + title only.
        if [[ "$i" = *"CVE-2025-26519"* && "$i" = *"musl libc 0.9.13 through 1.2.5 before 1.2.6 h"* ]]; then
            found=1
        fi
    done
    [ "$found" -eq 1 ]
}
