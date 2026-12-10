# Note: Intended to be run as "make run-blackbox-tests" or "make run-blackbox-ci"
#       Makefile target installs & checks all necessary tooling
#       Extra tools that are not covered in Makefile target needs to be added in verify_prerequisites()

load helpers_zot
load helpers_redis
load ../port_helper

function verify_prerequisites() {
    if [ ! $(command -v curl) ]; then
        echo "you need to install curl as a prerequisite to running the tests" >&3
        return 1
    fi

    if [ ! $(command -v docker) ]; then
        echo "you need to install docker as a prerequisite to running the tests" >&3
        return 1
    fi

    if [ ! $(command -v htpasswd) ]; then
        echo "you need to install htpasswd as a prerequisite to running the tests" >&3
        return 1
    fi

    if [ ! $(command -v python3) ]; then
        echo "you need to install python3 as a prerequisite to running the tests" >&3
        return 1
    fi

    return 0
}

REDIS_TEST_CONTAINER_NAME="redis_authn_server_local"
# what zot sends to redis waits this long in the relay below
REDIS_DELAY_MS=10

# A TCP relay on loopback that holds each chunk a client sends for a fixed delay before it passes it on;
# the answers go back at once. With redis on the same host, requests of one account that wait on the
# user's lock in the metaDB get it before they run out of retries; the delay stands in for a network
# between zot and redis.
function relay_start() {
    local listen_port=${1}
    local target_port=${2}
    local delay_ms=${3}

    python3 - "${listen_port}" "${target_port}" "${delay_ms}" <<'PY' &
import asyncio
import sys

listen_port, target_port, delay = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]) / 1000.0


async def pump(reader, writer, wait):
    try:
        while data := await reader.read(65536):
            if wait:
                await asyncio.sleep(wait)
            writer.write(data)
            await writer.drain()
    except ConnectionError:
        pass
    finally:
        writer.close()


async def handle(client_reader, client_writer):
    server_reader, server_writer = await asyncio.open_connection("127.0.0.1", target_port)
    await asyncio.gather(pump(client_reader, server_writer, delay), pump(server_reader, client_writer, 0))


async def main():
    server = await asyncio.start_server(handle, "127.0.0.1", listen_port)
    async with server:
        await server.serve_forever()


asyncio.run(main())
PY

    # zot_stop_all stops it with the zot server
    echo -n "$! " >> ${BATS_FILE_TMPDIR}/zot.pid

    # zot connects to redis when it starts, so wait until the relay listens
    for i in $(seq 1 50); do
        (exec 3<>/dev/tcp/127.0.0.1/${listen_port}) 2>/dev/null && return 0
        sleep 0.2
    done
    return 1
}

function setup_file() {
    # Verify prerequisites are available
    if ! verify_prerequisites; then
        exit 1
    fi

    htpasswd -bBn test test123 > ${BATS_FILE_TMPDIR}/htpasswd

    # Setup redis server, and the relay in front of it
    redis_port=$(get_free_port_for_service "redis")
    redis_start ${REDIS_TEST_CONTAINER_NAME} ${redis_port}
    for i in $(seq 1 50); do
        docker exec ${REDIS_TEST_CONTAINER_NAME} redis-cli ping 2>/dev/null | grep -q PONG && break
        sleep 0.2
    done
    relay_port=$(get_free_port_for_service "relay")
    relay_start ${relay_port} ${redis_port} ${REDIS_DELAY_MS}

    # Setup zot server
    local zot_root_dir=${BATS_FILE_TMPDIR}/zot
    local zot_config_file=${BATS_FILE_TMPDIR}/zot_redis_authn_config.json
    zot_port=$(get_free_port_for_service "zot")
    echo ${zot_port} > ${BATS_FILE_TMPDIR}/zot.port

    mkdir -p ${zot_root_dir}

    cat >${zot_config_file} <<EOF
{
    "distSpecVersion": "1.1.1",
    "storage": {
        "rootDirectory": "${zot_root_dir}",
        "remoteCache": true,
        "cacheDriver": {
            "name": "redis",
            "url": "redis://127.0.0.1:${relay_port}"
        }
    },
    "http": {
        "address": "127.0.0.1",
        "port": "${zot_port}",
        "auth": {
            "htpasswd": {
                "path": "${BATS_FILE_TMPDIR}/htpasswd"
            }
        }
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

@test "concurrent requests of one account all succeed" {
    zot_port=$(cat ${BATS_FILE_TMPDIR}/zot.port)
    num_clients=128
    num_requests=$((num_clients * 4))

    # without credentials zot answers 401
    run curl -s --connect-timeout 5 --max-time 30 -o /dev/null -w '%{http_code}' http://127.0.0.1:${zot_port}/v2/
    [ "$status" -eq 0 ]
    [ "$output" = "401" ]

    # the first request with credentials stores the user's profile in redis
    run curl -s --connect-timeout 5 --max-time 30 -o /dev/null -w '%{http_code}' -u test:test123 \
        http://127.0.0.1:${zot_port}/v2/
    [ "$status" -eq 0 ]
    [ "$output" = "200" ]
    run docker exec ${REDIS_TEST_CONTAINER_NAME} redis-cli --raw HEXISTS zot:UserData test
    [ "$status" -eq 0 ]
    [ "$output" = "1" ]

    for i in $(seq 1 ${num_requests}); do
        echo "url = \"http://127.0.0.1:${zot_port}/v2/\""
        echo "output = \"/dev/null\""
    done > ${BATS_FILE_TMPDIR}/curl-requests.txt

    # each request may take up to 30 s, so the whole burst ends within a few minutes even if zot stalls
    curl -s --connect-timeout 5 --max-time 30 --parallel --parallel-immediate --parallel-max ${num_clients} \
        -u test:test123 -w '%{http_code}\n' -K ${BATS_FILE_TMPDIR}/curl-requests.txt > ${BATS_FILE_TMPDIR}/status-codes.txt

    # number of responses per status code
    sort ${BATS_FILE_TMPDIR}/status-codes.txt | uniq -c
    [ "$(grep -c '^200$' ${BATS_FILE_TMPDIR}/status-codes.txt)" -eq ${num_requests} ]
}

function teardown_file() {
    zot_stop_all
    redis_stop ${REDIS_TEST_CONTAINER_NAME}
}
