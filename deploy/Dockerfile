# Образ стенду bWAPP для РГР (PHP 8.3 + Apache)
FROM php:8.3-apache

RUN docker-php-ext-install mysqli

COPY app/ /var/www/html/
COPY deploy/compat.php /var/www/compat.php
COPY deploy/php.ini /usr/local/etc/php/conf.d/zz-bwapp.ini

# БД живе в окремому контейнері з ім'ям db
RUN sed -i 's/\$db_server = "localhost";/$db_server = "db";/' /var/www/html/admin/settings.php \
 && mkdir -p /var/www/html/logs \
 && chown -R www-data:www-data /var/www/html
