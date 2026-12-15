FROM nginx:1.30.8@sha256:755983e0e0e568e4c86297cc91485d7a6f9fb73e42d8a19cdba3eac9e8b8cfc9

COPY nginx.conf /etc/nginx/nginx.conf
COPY nginx/ /usr/share/nginx/html/
RUN rm -f /etc/nginx/conf.d/default.conf /var/log/nginx/access.log /var/log/nginx/error.log \
 && printf 'alice:{PLAIN}Wonderland-2026\n' > /etc/nginx/htpasswd
