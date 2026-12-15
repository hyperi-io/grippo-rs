FROM httpd:2.4.71@sha256:eef26a140e2817b6d9fa9b9eba883eb79b5a40032ca988503c8f7e40f90d0959

COPY httpd/ /usr/local/apache2/
RUN echo 'Include conf/own.conf' >> conf/httpd.conf \
 && htpasswd -bc conf/htpasswd alice 'Wonderland-2026' \
 && chmod +x cgi-bin/*.sh
