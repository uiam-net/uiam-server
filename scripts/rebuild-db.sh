#!/bin/bash

set -euo pipefail

# ============================================================================
# UIAM 数据库重建脚本
# 默认重建 PostgreSQL 数据库，也可通过 DB_TYPE=mysql 切换到 MySQL。
# ============================================================================
#
# PostgreSQL（默认）：
#   ./scripts/rebuild-db.sh
#   ./scripts/rebuild-db.sh your_password
#   DB_PASSWORD=your_password ./scripts/rebuild-db.sh
#   PGPASSWORD=your_password ./scripts/rebuild-db.sh
#
# MySQL（可选）：
#   DB_TYPE=mysql ./scripts/rebuild-db.sh
#   DB_TYPE=mysql MYSQL_PWD=your_password ./scripts/rebuild-db.sh
#
# 自定义数据库名/前缀：
#   DB_NAME=uiam_prod DB_PREFIX=prod_ ./scripts/rebuild-db.sh
#   DB_TYPE=mysql DB_NAME=uiam_prod DB_PREFIX=prod_ MYSQL_PWD=your_password ./scripts/rebuild-db.sh
#
# 默认值：
#   DB_TYPE=pg
#   DB_NAME=uiam_test
#   PG_SCHEMA=uiam
# ============================================================================

GREEN='\033[0;32m'
BLUE='\033[0;34m'
RED='\033[0;31m'
NC='\033[0m'

DB_TYPE=${DB_TYPE:-pg}
DB_PREFIX=${DB_PREFIX:-}
DB_NAME=${DB_NAME:-uiam_test}
FULL_DB_NAME="${DB_PREFIX}${DB_NAME}"

resolve_password() {
	local label="$1"
	shift

	if [ -n "${1:-}" ]; then
		echo "$1"
		return
	fi

	for value in "$@"; do
		if [ -n "${value:-}" ]; then
			echo "$value"
			return
		fi
	done

	local password
	echo -n "${label} 密码: " >&2
	read -r -s password
	echo >&2
	echo "$password"
}

find_bin() {
	for candidate in "$@"; do
		if [ -x "$candidate" ]; then
			echo "$candidate"
			return 0
		fi
	done
	return 1
}

rebuild_pg() {
	local psql_bin
	psql_bin="$(find_bin \
		"/opt/homebrew/bin/psql" \
		"/usr/local/bin/psql" \
		"$(command -v psql 2>/dev/null || true)")" || true

	if [ -z "${psql_bin:-}" ]; then
		echo -e "${RED}❌ PostgreSQL 客户端未找到${NC}"
		echo "请安装：brew install libpq"
		echo "并确保 psql 在 PATH 中，或执行：brew link --force libpq"
		exit 1
	fi

	local pg_user pg_host pg_port pg_schema pg_maintenance_db pg_password
	pg_user=${PG_USERNAME:-${PG_USER:-postgres}}
	pg_host=${PG_HOST:-127.0.0.1}
	pg_port=${PG_PORT:-5432}
	pg_schema=${PG_SCHEMA:-public}
	pg_maintenance_db=${PG_MAINTENANCE_DB:-postgres}
	pg_password="$(resolve_password "PostgreSQL" "${1:-}" "${DB_PASSWORD:-}" "${PG_PASSWORD:-}" "${PGPASSWORD:-}")"

	export PGPASSWORD="$pg_password"

	echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
	echo -e "${BLUE}重建 PostgreSQL 数据库: ${FULL_DB_NAME}${NC}"
	echo -e "${BLUE}Schema: ${pg_schema}${NC}"
	echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
	echo ""

	if "$psql_bin" -h "$pg_host" -p "$pg_port" -U "$pg_user" -d "$pg_maintenance_db" -v ON_ERROR_STOP=1 \
		-c "DROP DATABASE IF EXISTS \"$FULL_DB_NAME\" WITH (FORCE);" >/dev/null 2>&1; then
		echo -e "${GREEN}✅${NC} 旧数据库已删除"
	else
		echo -e "${RED}❌ 删除 PostgreSQL 数据库失败${NC}"
		echo "提示：检查密码、权限或 PostgreSQL 服务是否运行"
		exit 1
	fi

	if "$psql_bin" -h "$pg_host" -p "$pg_port" -U "$pg_user" -d "$pg_maintenance_db" -v ON_ERROR_STOP=1 \
		-c "CREATE DATABASE \"$FULL_DB_NAME\";" >/dev/null 2>&1; then
		echo -e "${GREEN}✅${NC} 新数据库已创建"
	else
		echo -e "${RED}❌ 创建 PostgreSQL 数据库失败${NC}"
		exit 1
	fi

	if "$psql_bin" -h "$pg_host" -p "$pg_port" -U "$pg_user" -d "$FULL_DB_NAME" -v ON_ERROR_STOP=1 \
		-c "CREATE SCHEMA IF NOT EXISTS \"$pg_schema\" AUTHORIZATION \"$pg_user\";" >/dev/null 2>&1; then
		echo -e "${GREEN}✅${NC} Schema 已创建"
	else
		echo -e "${RED}❌ 创建 PostgreSQL Schema 失败${NC}"
		exit 1
	fi
}

rebuild_mysql() {
	local mysql_bin
	mysql_bin="$(find_bin \
		"/opt/homebrew/Cellar/mysql-client/9.6.0/bin/mysql" \
		"/opt/homebrew/Cellar/mysql-client@8.4/8.4.8/bin/mysql" \
		"/opt/homebrew/bin/mysql" \
		"/usr/local/bin/mysql" \
		"$(command -v mysql 2>/dev/null || true)")" || true

	if [ -z "${mysql_bin:-}" ]; then
		echo -e "${RED}❌ MySQL 客户端未找到${NC}"
		echo "请安装：brew install mysql-client"
		exit 1
	fi

	local mysql_user mysql_host mysql_port mysql_password
	mysql_user=${MYSQL_USERNAME:-${MYSQL_USER:-root}}
	mysql_host=${MYSQL_HOST:-127.0.0.1}
	mysql_port=${MYSQL_PORT:-3306}
	mysql_password="$(resolve_password "MySQL" "${1:-}" "${DB_PASSWORD:-}" "${MYSQL_PASSWORD:-}" "${MYSQL_PWD:-}")"

	echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
	echo -e "${BLUE}重建 MySQL 数据库: ${FULL_DB_NAME}${NC}"
	echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
	echo ""

	if "$mysql_bin" -h "$mysql_host" -P "$mysql_port" -u "$mysql_user" -p"$mysql_password" \
		-e "DROP DATABASE IF EXISTS \`$FULL_DB_NAME\`;" >/dev/null 2>&1; then
		echo -e "${GREEN}✅${NC} 旧数据库已删除"
	else
		echo -e "${RED}❌ 删除 MySQL 数据库失败${NC}"
		echo "提示：检查密码、权限或 MySQL 服务是否运行"
		exit 1
	fi

	if "$mysql_bin" -h "$mysql_host" -P "$mysql_port" -u "$mysql_user" -p"$mysql_password" \
		-e "CREATE DATABASE \`$FULL_DB_NAME\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;" >/dev/null 2>&1; then
		echo -e "${GREEN}✅${NC} 新数据库已创建"
	else
		echo -e "${RED}❌ 创建 MySQL 数据库失败${NC}"
		exit 1
	fi
}

case "$DB_TYPE" in
	pg|postgres|postgresql)
		rebuild_pg "${1:-}"
		;;
	mysql)
		rebuild_mysql "${1:-}"
		;;
	*)
		echo -e "${RED}❌ 不支持的 DB_TYPE: ${DB_TYPE}${NC}"
		echo "支持值：pg、postgres、postgresql、mysql"
		exit 1
		;;
esac

echo ""
echo -e "${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${GREEN}🎉 完成！数据库已重建${NC}"
echo -e "${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo ""
echo "下一步："
echo "  默认 PostgreSQL：./gradlew :uiam-server:bootRun"
echo "  切换 MySQL：SPRING_PROFILES_ACTIVE=dev,mysql ./gradlew :uiam-server:bootRun"
echo "  需要回填 UUID：UIAM_UUID_BACKFILL_ENABLED=true ./gradlew :uiam-server:bootRun"
echo ""
