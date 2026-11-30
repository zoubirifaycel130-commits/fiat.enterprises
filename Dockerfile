FROM php:8.3-apache

LABEL org.opencontainers.image.title="ip-resolver" \
      org.opencontainers.image.description="Resolution DNS d'un lien : IPv4/IPv6/CNAME"

# --- Extension intl : necessaire pour idn_to_ascii() (domaines IDN) ---
RUN apt-get update \
 && apt-get install -y --no-install-recommends libicu-dev \
 && docker-php-ext-install -j"$(nproc)" intl \
 && rm -rf /var/lib/apt/lists/*

# --- Configuration PHP (production) ---
RUN { \
        echo 'expose_php = Off'; \
        echo 'display_errors = Off'; \
        echo 'log_errors = On'; \
        echo 'error_log = /dev/stderr'; \
        echo 'date.timezone = Africa/Casablanca'; \
        echo 'default_charset = "UTF-8"'; \
    } > /usr/local/etc/php/conf.d/zz-app.ini

# --- Configuration Apache (durcissement) ---
RUN a2enmod headers \
 && { \
        echo 'ServerTokens Prod'; \
        echo 'ServerSignature Off'; \# --- Configuration Apache (durcissement) ---
RUN a2enmod headers \
    && { \
        echo 'ServerTokens Prod'; \
        echo 'ServerSignature Off'; \
        echo 'TraceEnable Off'; \
        echo 'Header always set X-Content-Type-Options "nosniff"'; \
        echo 'Header always set X-Frame-Options "SAMEORIGIN"'; \
        echo 'Header always set Referrer-Policy "no-referrer"'; \
    } > /etc/apache2/conf-available/security-docker.conf \
    && a2enconf security-docker
        echo 'TraceEnable Off'; \
        echo 'Header always set X-Content-Type-Options "nosniff"'; \
        echo 'Header always set X-Frame-Options "SAMEORIGIN"'; \
        echo 'Header always set Referrer-Policy "no-referrer"'; \
    } > /etc/apache2/conf-available/security.conf.docker \
a2enconf security-docker.conf

# --- Copie de l'application ---
COPY ip.php /var/www/html/index.php

# --- Permissions : lecture seule pour www-data ---
RUN chown -R root:root /var/www/html \
 && chmod -R 0644 /var/www/html \
 && find /var/www/html -type d -exec chmod 0755 {} \;

EXPOSE 80

CMD ["apache2-foreground"]
