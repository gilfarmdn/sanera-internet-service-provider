# Skrip inisialisasi dimasukkan ke dalam image, tidak lewat mount folder.
# Mount folder di Docker Desktop (terutama drive selain C:) kadang terbaca kosong,
# sehingga database terbentuk tanpa role dan tabel.
FROM postgres:16

COPY 01-roles.sh 02-schema.sql /docker-entrypoint-initdb.d/
# Ubah akhiran baris Windows (CRLF) menjadi LF, supaya aman walau file pernah diedit di Windows
RUN sed -i 's/\r$//' /docker-entrypoint-initdb.d/* \
 && chmod 0755 /docker-entrypoint-initdb.d/01-roles.sh \
 && chmod 0644 /docker-entrypoint-initdb.d/02-schema.sql
