#!/usr/bin/env bash
# Запуск стенду без Docker (Linux): PHP built-in server + MariaDB, тільки 127.0.0.1.
# Потрібно: php (mysqli), mariadb-server. Запускати з кореня репозиторію.
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p /run/mysqld && chown mysql:mysql /run/mysqld 2>/dev/null || true
pgrep -x mariadbd >/dev/null || pgrep -x mysqld >/dev/null || (mysqld_safe --bind-address=127.0.0.1 >/tmp/mysqld.log 2>&1 &)
sleep 5
mysql -uroot -e "ALTER USER root@localhost IDENTIFIED VIA mysql_native_password USING PASSWORD(''); FLUSH PRIVILEGES;" || true
mkdir -p "$ROOT/app/logs"
cd "$ROOT/app"
php -d auto_prepend_file="$ROOT/deploy/compat.php" -d display_errors=0 \
    -d session.cookie_httponly=1 -d session.cookie_samesite=Lax -d session.use_strict_mode=1 \
    -S 127.0.0.1:8080 -t . >/tmp/bwapp-php.log 2>&1 &
sleep 2
curl -s "http://127.0.0.1:8080/install.php?install=yes" >/dev/null
echo "bWAPP: http://127.0.0.1:8080/login.php  (bee / bug)"
