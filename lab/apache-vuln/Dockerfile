# Apache 2.4.49 REALMENTE vulnerable a CVE-2021-41773 (path traversal LECTURA).
# El stock httpd:2.4.49 NO es explotable por default (<Directory /> denied).
# Delta estilo vulhub: root granted. cgid queda DESACTIVado a propósito: con
# mod_cgi cargado el traversal intenta EJECUTAR el archivo (500 para /etc/passwd);
# sin cgi, lo sirve como estático (200) — que es lo que demuestra el proof-only.
FROM httpd:2.4.49
RUN sed -i '/<Directory \/>/,/<\/Directory>/ s/Require all denied/Require all granted/' conf/httpd.conf