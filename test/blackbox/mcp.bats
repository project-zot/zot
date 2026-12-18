# Note: Intended to be run as "make run-blackbox-tests BATS_TEST_FILE_PATH=test/blackbox/mcp.bats" or "make run-blackbox-ci"
#       Makefile target installs & checks all necessary tooling
#       Extra tools that are not covered in Makefile target needs to be added in verify_prerequisites()
#
# Exercises the MCP extension end to end with test/mcpclient, a client built on the official MCP Go SDK,
# and with curl for the HTTP-level checks. See test/mcpclient/README.md for the test strategy.

load helpers_zot
load ../port_helper

ADMIN_USER=admin
ADMIN_PASS=adm1n*Pass
AGENT_USER=agent
AGENT_PASS=ag3nt*Pass
SBOM_TYPE=application/spdx+json
TRUSTED_ORIGIN=https://ui.example.com

function verify_prerequisites() {
    for tool in curl jq htpasswd oras skopeo go; do
        if [ ! $(command -v ${tool}) ]; then
            echo "you need to install ${tool} as a prerequisite to running the tests" >&3
            return 1
        fi
    done

    return 0
}

function setup_file() {
    if ! verify_prerequisites; then
        exit 1
    fi

    MCP_CLIENT=${BATS_FILE_TMPDIR}/mcpclient
    (cd ${ROOT_DIR} && go build -o ${MCP_CLIENT} ./test/mcpclient)

    skopeo --insecure-policy copy --format=oci docker://ghcr.io/project-zot/test-images/busybox:1.36 \
        oci:${TEST_DATA_DIR}/busybox:1.36

    local zot_root_dir=${BATS_FILE_TMPDIR}/zot
    local zot_config_file=${BATS_FILE_TMPDIR}/zot_config.json
    local zot_htpasswd_file=${BATS_FILE_TMPDIR}/htpasswd
    mkdir -p ${zot_root_dir}
    zot_port=$(get_free_port_for_service "zot")
    echo ${zot_port} > ${BATS_FILE_TMPDIR}/zot.port

    htpasswd -Bbn ${ADMIN_USER} ${ADMIN_PASS} >> ${zot_htpasswd_file}
    htpasswd -Bbn ${AGENT_USER} ${AGENT_PASS} >> ${zot_htpasswd_file}

    # The agent may read public/** only, and is the only member of ai-agents, the one group allowed
    # to use MCP. The admin may read everything but may not use MCP.
    cat > ${zot_config_file}<<EOF
{
    "distSpecVersion": "1.1.1",
    "storage": {
        "rootDirectory": "${zot_root_dir}"
    },
    "http": {
        "address": "127.0.0.1",
        "port": "${zot_port}",
        "allowOrigin": "${TRUSTED_ORIGIN}",
        "auth": {
            "htpasswd": {
                "path": "${zot_htpasswd_file}"
            },
            "apikey": true
        },
        "accessControl": {
            "groups": {
                "ai-agents": {
                    "users": ["${AGENT_USER}"]
                }
            },
            "repositories": {
                "**": {
                    "policies": [
                        {"users": ["${ADMIN_USER}"], "actions": ["read", "create", "update"]}
                    ]
                },
                "public/**": {
                    "policies": [
                        {"users": ["${ADMIN_USER}"], "actions": ["read", "create", "update"]},
                        {"groups": ["ai-agents"], "actions": ["read"]}
                    ]
                }
            }
        }
    },
    "log": {
        "level": "debug",
        "output": "${BATS_FILE_TMPDIR}/zot.log"
    },
    "extensions": {
        "search": {
            "enable": true
        },
        "mcp": {
            "enable": true,
            "access": {
                "allowedGroups": ["ai-agents"]
            },
            "limits": {
                "maxResults": 10
            }
        }
    }
}
EOF
    zot_serve ${ZOT_PATH} ${zot_config_file}
    wait_zot_reachable ${zot_port}

    for repo in public/busybox private/busybox; do
        skopeo --insecure-policy copy --dest-creds ${ADMIN_USER}:${ADMIN_PASS} --dest-tls-verify=false \
            oci:${TEST_DATA_DIR}/busybox:1.36 docker://127.0.0.1:${zot_port}/${repo}:1.36
    done

    local sbom=${BATS_FILE_TMPDIR}/sbom.json
    echo '{"spdxVersion": "SPDX-2.3"}' > ${sbom}
    (cd ${BATS_FILE_TMPDIR} && oras attach --plain-http --username ${ADMIN_USER} --password ${ADMIN_PASS} \
        --artifact-type ${SBOM_TYPE} 127.0.0.1:${zot_port}/public/busybox:1.36 sbom.json)
}

function teardown() {
    # conditionally printing on failure is possible from teardown but not from teardown_file
    cat ${BATS_FILE_TMPDIR}/zot.log
}

function teardown_file() {
    zot_stop_all
}

function mcp_url() {
    echo "http://127.0.0.1:$(cat ${BATS_FILE_TMPDIR}/zot.port)/v2/_zot/ext/mcp"
}

# mcp runs the test client as the agent.
function mcp() {
    ${BATS_FILE_TMPDIR}/mcpclient --url $(mcp_url) --user ${AGENT_USER} --password ${AGENT_PASS} "$@"
}

# initialize_status prints the HTTP status of an MCP initialize request sent with the given curl options.
function initialize_status() {
    curl -s -o /dev/null -w '%{http_code}' -X POST "$@" \
        -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
        -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"0"}}}' \
        $(mcp_url)
}

@test "anonymous callers are rejected" {
    run initialize_status
    [ "$status" -eq 0 ]
    [ "$output" = "401" ]
}

@test "users outside access.allowedGroups are rejected, even with read access to every repository" {
    run initialize_status -u ${ADMIN_USER}:${ADMIN_PASS}
    [ "$status" -eq 0 ]
    [ "$output" = "403" ]
}

@test "the agent is offered the read-only tools" {
    run mcp tools
    [ "$status" -eq 0 ]
    [ "$(echo "$output" | sort | tr '\n' ' ')" = "get_image list_referrers search_images " ]
}

@test "search_images returns only the repositories the agent can read" {
    run mcp call search_images '{"query":"busybox"}'
    [ "$status" -eq 0 ]
    [ "$(echo "$output" | jq -c '[.repositories[].name]')" = '["public/busybox"]' ]
    [ "$(echo "$output" | jq '.total')" -eq 1 ]
}

@test "get_image describes the image the registry serves" {
    zot_port=`cat ${BATS_FILE_TMPDIR}/zot.port`
    digest=$(curl -s -I -u ${ADMIN_USER}:${ADMIN_PASS} \
        -H 'Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json' \
        http://127.0.0.1:${zot_port}/v2/public/busybox/manifests/1.36 \
        | grep -i '^docker-content-digest:' | awk '{print $2}' | tr -d '\r')
    [ -n "${digest}" ]

    run mcp call get_image '{"image":"public/busybox:1.36"}'
    [ "$status" -eq 0 ]
    [ "$(echo "$output" | jq -r '.digest')" = "${digest}" ]
    [ "$(echo "$output" | jq -r '.signed')" = "false" ]
    [ "$(echo "$output" | jq '.manifests | length')" -ge 1 ]
}

@test "images the agent cannot read look like missing ones" {
    run mcp call get_image '{"image":"private/busybox:1.36"}'
    [ "$status" -eq 2 ]
    [[ "$output" == *"not found or not accessible"* ]]

    run mcp call get_image '{"image":"public/busybox:9.99"}'
    [ "$status" -eq 2 ]
    [[ "$output" == *"not found or not accessible"* ]]
}

@test "list_referrers returns the SBOM attached to the image" {
    run mcp call list_referrers '{"image":"public/busybox:1.36"}'
    [ "$status" -eq 0 ]
    [ "$(echo "$output" | jq -r '.referrers[0].artifactType')" = "${SBOM_TYPE}" ]

    run mcp call list_referrers '{"image":"public/busybox:1.36","artifactTypes":["application/vnd.example"]}'
    [ "$status" -eq 0 ]
    [ "$(echo "$output" | jq '.total')" -eq 0 ]
}

@test "invalid arguments are returned as tool errors" {
    run mcp call get_image '{"image":"not a reference"}'
    [ "$status" -eq 2 ]

    run mcp call search_images '{"query":"busybox","unknown":true}'
    [ "$status" -eq 2 ]
}

@test "an API key works as the agent's credential" {
    zot_port=`cat ${BATS_FILE_TMPDIR}/zot.port`
    api_key=$(curl -s -u ${AGENT_USER}:${AGENT_PASS} -X POST -H 'Content-Type: application/json' \
        -d '{"label":"mcp-blackbox","scopes":["public/**"]}' \
        http://127.0.0.1:${zot_port}/zot/auth/apikey | jq -r '.apiKey')
    [[ "${api_key}" == zak_* ]]

    run ${BATS_FILE_TMPDIR}/mcpclient --url $(mcp_url) --user ${AGENT_USER} --password ${api_key} \
        call search_images '{"query":"busybox"}'
    [ "$status" -eq 0 ]
    [ "$(echo "$output" | jq '.total')" -eq 1 ]
}

@test "browsers get CORS headers for trusted origins only" {
    headers=$(curl -s -D - -o /dev/null -X OPTIONS -H "Origin: ${TRUSTED_ORIGIN}" \
        -H 'Access-Control-Request-Method: POST' $(mcp_url))
    [[ "${headers}" == *"Access-Control-Allow-Origin: ${TRUSTED_ORIGIN}"* ]]

    headers=$(curl -s -D - -o /dev/null -X OPTIONS -H 'Origin: https://evil.example' \
        -H 'Access-Control-Request-Method: POST' $(mcp_url))
    [[ "${headers}" != *"Access-Control-Allow-Origin"* ]]

    run initialize_status -u ${AGENT_USER}:${AGENT_PASS} -H 'Origin: https://evil.example'
    [ "$output" = "403" ]
}

@test "concurrent agents get no errors" {
    run mcp load --concurrency 8 --requests 400 \
        search_images '{"query":"busybox"}' \
        get_image '{"image":"public/busybox:1.36"}' \
        list_referrers '{"image":"public/busybox:1.36"}'
    [ "$status" -eq 0 ]
    [ "$(echo "$output" | jq '.requests')" -eq 400 ]
    [ "$(echo "$output" | jq '.errorRate')" = "0" ]
}
