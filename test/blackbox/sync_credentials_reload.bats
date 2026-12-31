# Note: Intended to be run as "make run-blackbox-tests" or "make run-blackbox-ci"
#       Makefile target installs & checks all necessary tooling

load helpers_zot
load helpers_wait
load ../port_helper

function verify_prerequisites {
    if [ ! $(command -v curl) ]; then
        echo "you need to install curl as a prerequisite to running the tests" >&3
        return 1
    fi

    if [ ! $(command -v htpasswd) ]; then
        echo "you need to install htpasswd as a prerequisite to running the tests" >&3
        return 1
    fi

    if [ ! $(command -v skopeo) ]; then
        echo "you need to install skopeo as a prerequisite to running the tests" >&3
        return 1
    fi

    return 0
}

function setup_file() {
    # Verify prerequisites are available
    if ! verify_prerequisites; then
        exit 1
    fi

    skopeo --insecure-policy copy --format=oci docker://ghcr.io/project-zot/test-images/busybox:1.36 oci:${TEST_DATA_DIR}/busybox:1.36

    local upstream_root_dir=${BATS_FILE_TMPDIR}/upstream
    local downstream_root_dir=${BATS_FILE_TMPDIR}/downstream
    local upstream_config_file=${BATS_FILE_TMPDIR}/upstream_config.json
    local downstream_config_file=${BATS_FILE_TMPDIR}/downstream_config.json
    local downstream_log_file=${BATS_FILE_TMPDIR}/downstream.log
    local upstream_htpasswd_file=${BATS_FILE_TMPDIR}/htpasswd
    local downstream_credentials_file=${BATS_FILE_TMPDIR}/credentials.json
    mkdir -p ${upstream_root_dir} ${downstream_root_dir}

    upstream_port=$(get_free_port_for_service "upstream")
    downstream_port=$(get_free_port_for_service "downstream")

    # The upstream has a single user. The test rotates that user's password.
    htpasswd -Bbn ${AUTH_USER} ${AUTH_PASS} >> ${upstream_htpasswd_file}

    # What the downstream authenticates with. The test replaces this file.
    cat > ${downstream_credentials_file} <<EOF
{"127.0.0.1:${upstream_port}":{"username":"${AUTH_USER}","password":"${AUTH_PASS}"}}
EOF

    cat > ${upstream_config_file} <<EOF
{
    "distSpecVersion": "1.1.1",
    "storage": {
        "rootDirectory": "${upstream_root_dir}"
    },
    "http": {
        "address": "127.0.0.1",
        "port": "${upstream_port}",
        "auth": {
            "htpasswd": {
                "path": "${upstream_htpasswd_file}"
            }
        },
        "accessControl": {
            "repositories": {
                "**": {
                    "policies": [
                        {
                            "users": ["${AUTH_USER}"],
                            "actions": ["read", "create", "update"]
                        }
                    ]
                }
            }
        }
    },
    "log": {
        "level": "debug",
        "output": "${BATS_FILE_TMPDIR}/upstream.log"
    }
}
EOF

    cat > ${downstream_config_file} <<EOF
{
    "distSpecVersion": "1.1.1",
    "storage": {
        "rootDirectory": "${downstream_root_dir}"
    },
    "http": {
        "address": "127.0.0.1",
        "port": "${downstream_port}"
    },
    "extensions": {
        "sync": {
            "enable": true,
            "credentialsFile": "${downstream_credentials_file}",
            "registries": [
                {
                    "urls": ["http://127.0.0.1:${upstream_port}"],
                    "tlsVerify": false,
                    "pollInterval": "1s",
                    "content": [
                        {
                            "prefix": "/reload"
                        }
                    ]
                }
            ]
        }
    },
    "log": {
        "level": "debug",
        "output": "${downstream_log_file}"
    }
}
EOF

    zot_serve ${ZOT_PATH} ${upstream_config_file}
    zot_serve ${ZOT_PATH} ${downstream_config_file}
    wait_zot_reachable ${upstream_port}
    wait_zot_reachable ${downstream_port}

    # setup_file variables don't reach the tests
    echo ${upstream_port} > ${BATS_FILE_TMPDIR}/upstream.port
    echo ${downstream_port} > ${BATS_FILE_TMPDIR}/downstream.port
    # The second zot started is the downstream.
    cat ${BATS_FILE_TMPDIR}/zot.pid | awk '{print $2}' > ${BATS_FILE_TMPDIR}/downstream.pid
}

function teardown_file() {
    zot_stop_all
}

function wait_for_synced_tag() {
    local port=${1}
    local tag=${2}
    local tries=0

    while [ ${tries} -lt 60 ]; do
        if curl -sf "http://127.0.0.1:${port}/v2/reload/tags/list" | grep -q "\"${tag}\""; then
            return 0
        fi
        tries=$((tries + 1))
        sleep 1
    done

    echo "tag ${tag} was not synced within 60s" >&3

    return 1
}

@test "sync picks up rotated credentials from a replaced credentials file" {
    upstream_port=$(cat ${BATS_FILE_TMPDIR}/upstream.port)
    downstream_port=$(cat ${BATS_FILE_TMPDIR}/downstream.port)
    downstream_pid=$(cat ${BATS_FILE_TMPDIR}/downstream.pid)
    local upstream_htpasswd_file=${BATS_FILE_TMPDIR}/htpasswd
    local downstream_credentials_file=${BATS_FILE_TMPDIR}/credentials.json
    local downstream_log_file=${BATS_FILE_TMPDIR}/downstream.log

    # The initial credentials work.
    run skopeo --insecure-policy copy --dest-creds "${AUTH_USER}:${AUTH_PASS}" --dest-tls-verify=false \
        oci:${TEST_DATA_DIR}/busybox:1.36 "docker://127.0.0.1:${upstream_port}/reload:v1"
    [ "$status" -eq 0 ]
    wait_for_synced_tag "${downstream_port}" v1

    # Rotate the upstream password. zot reloads the htpasswd file by itself.
    htpasswd -Bbn ${AUTH_USER} ${AUTH_PASS2} > ${upstream_htpasswd_file}
    retry_until_success 20 0.5 curl -sf -u "${AUTH_USER}:${AUTH_PASS2}" "http://127.0.0.1:${upstream_port}/v2/"
    run skopeo --insecure-policy copy --dest-creds "${AUTH_USER}:${AUTH_PASS2}" --dest-tls-verify=false \
        oci:${TEST_DATA_DIR}/busybox:1.36 "docker://127.0.0.1:${upstream_port}/reload:v2"
    [ "$status" -eq 0 ]

    # The downstream still uses the old credentials, which no longer work,
    # so the new tag does not arrive yet.
    sleep 3
    run curl -sf "http://127.0.0.1:${downstream_port}/v2/reload/tags/list"
    [ "$output" != *'"v2"'* ]

    # Replace the credentials file.
    cat > "${downstream_credentials_file}.tmp" <<EOF
{"127.0.0.1:${upstream_port}":{"username":"${AUTH_USER}","password":"${AUTH_PASS2}"}}
EOF
    mv "${downstream_credentials_file}.tmp" "${downstream_credentials_file}"

    # The next sync picks up the new tag, without restarting zot.
    wait_for_synced_tag "${downstream_port}" v2
    wait_for_string "reloaded the upstream remote registry credentials from file" "${downstream_log_file}" 30
    kill -0 "${downstream_pid}" 2>/dev/null
}
