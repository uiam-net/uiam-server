#!/usr/bin/env bash
set -euo pipefail

MODE="${1:-both}"
case "$MODE" in
  pg|mysql|both) ;;
  *)
    echo "Usage: $0 [pg|mysql|both]" >&2
    exit 2
    ;;
esac

cd "$(dirname "$0")/.."

COMPOSE_CMD=(docker compose -p uiam-e2e -f scripts/docker/docker-compose.e2e.yml)

cleanup() {
  "${COMPOSE_CMD[@]}" down -v --remove-orphans || true
}
# 清理只挂在 EXIT 上；INT/TERM 仅转发为退出码——若让信号 trap 直接执行 cleanup，
# bash 会在 handler 返回后继续原流程（both 模式下中断 pg 后仍会起 mysql），且信号期间无法再清理。
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

run_one() {
  local db="$1"
  local db_service jdbc_url db_user

  case "$db" in
    pg)
      db_service="postgres"
      jdbc_url="jdbc:postgresql://127.0.0.1:15432/uiam_e2e_pg?stringtype=unspecified"
      db_user="postgres"
      ;;
    mysql)
      db_service="mysql"
      jdbc_url="jdbc:mysql://127.0.0.1:13306/uiam_e2e_mysql?useUnicode=true&characterEncoding=utf8&serverTimezone=GMT%2B8&useSSL=false&allowPublicKeyRetrieval=true"
      db_user="root"
      ;;
    *)
      echo "Unknown db: $db" >&2
      return 2
      ;;
  esac

  echo "==> [e2e:$db] 启动隔离依赖 ($db_service + redis)"
  "${COMPOSE_CMD[@]}" down -v --remove-orphans || true
  local up_rc=0
  "${COMPOSE_CMD[@]}" up -d --wait "$db_service" redis || up_rc=$?
  if [[ "$up_rc" -ne 0 ]]; then
    echo "==> [e2e:$db] 隔离依赖启动失败 (exit $up_rc)，跳过测试并清理" >&2
    "${COMPOSE_CMD[@]}" down -v --remove-orphans || true
    return "$up_rc"
  fi

  echo "==> [e2e:$db] 运行测试 (${TEST_FILTER:-net.uiam.server.e2e.E2eSuite})"
  local rc=0
  env \
    UIAM_E2E_JDBC_URL="$jdbc_url" \
    UIAM_E2E_DB_USER="$db_user" \
    UIAM_E2E_DB_PASSWORD="e2e" \
    UIAM_E2E_REDIS_HOST="127.0.0.1" \
    UIAM_E2E_REDIS_PORT="16379" \
    UIAM_E2E_REDIS_PASSWORD="" \
    ./gradlew :uiam-server:test --tests "${TEST_FILTER:-net.uiam.server.e2e.E2eSuite}" --rerun || rc=$?

  echo "==> [e2e:$db] 清理隔离依赖"
  "${COMPOSE_CMD[@]}" down -v --remove-orphans || true
  return "$rc"
}

print_result() {
  local db="$1"
  local rc="$2"
  if [[ "$rc" -eq 0 ]]; then
    echo "$db PASS (exit 0)"
  else
    echo "$db FAIL (exit $rc)"
  fi
}

case "$MODE" in
  pg)
    rc=0
    run_one pg || rc=$?
    echo "=== E2E Summary ==="
    print_result pg "$rc"
    exit "$rc"
    ;;
  mysql)
    rc=0
    run_one mysql || rc=$?
    echo "=== E2E Summary ==="
    print_result mysql "$rc"
    exit "$rc"
    ;;
  both)
    pg_rc=0
    mysql_rc=0
    run_one pg || pg_rc=$?
    run_one mysql || mysql_rc=$?
    echo "=== E2E Summary ==="
    print_result pg "$pg_rc"
    print_result mysql "$mysql_rc"
    if [[ "$pg_rc" -ne 0 || "$mysql_rc" -ne 0 ]]; then
      exit 1
    fi
    exit 0
    ;;
esac
